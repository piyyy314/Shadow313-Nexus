"""Sandbox-aware plugin executor.

Plugins execute only inside bubblewrap with isolated namespaces, read-only
runtime/plugin mounts, no network namespace access, and a minimal environment.
If bubblewrap is unavailable, execution fails closed.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from .manifest import PluginManifest
from .signing import PluginArtifactSigner

TIMEOUT = 30
MAX_CONTEXT_BYTES = 64 * 1024
MAX_OUTPUT_BYTES = 64 * 1024


class PluginRunner:
    """Execute plugin code only when the Linux bubblewrap sandbox is available."""

    def __init__(
        self,
        manifest: PluginManifest,
        require_signed: bool = True,
        signer: PluginArtifactSigner | None = None,
    ) -> None:
        if not isinstance(require_signed, bool):
            raise ValueError("require_signed must be a boolean")
        self.manifest = manifest
        self.require_signed = require_signed
        self.signer = signer or PluginArtifactSigner()

    def _sandbox_command(self, manifest: PluginManifest | None = None) -> list[str] | None:
        if not sys.platform.startswith("linux"):
            return None
        bwrap = shutil.which("bwrap")
        if bwrap is None:
            return None

        manifest = manifest or self.manifest
        plugin_root = manifest.path.resolve()
        entry_path = manifest.entry_path.resolve()
        if not entry_path.is_relative_to(plugin_root):
            raise ValueError("Plugin entry escapes its root directory")
        entry_relative = entry_path.relative_to(plugin_root).as_posix()

        command = [
            bwrap,
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--cap-drop",
            "ALL",
        ]

        mounted_roots: list[Path] = []
        for runtime_path in (
            Path("/usr"),
            Path("/bin"),
            Path("/lib"),
            Path("/lib64"),
        ):
            if not runtime_path.exists():
                continue
            source_path = runtime_path.resolve()
            command.extend(["--ro-bind", str(source_path), str(runtime_path)])
            mounted_roots.append(source_path)

        for runtime_path in (
            Path(sys.prefix),
            Path(sys.base_prefix),
            Path(sys.exec_prefix),
            Path(sys.executable).resolve().parent,
        ):
            if not runtime_path.exists():
                continue
            source_path = runtime_path.resolve()
            if any(
                source_path == root or source_path.is_relative_to(root) for root in mounted_roots
            ):
                continue
            command.extend(["--ro-bind", str(source_path), str(runtime_path)])
            mounted_roots.append(source_path)

        command.extend(["--dir", "/etc"])
        ld_cache = Path("/etc/ld.so.cache")
        if ld_cache.is_file():
            command.extend(["--ro-bind", str(ld_cache), str(ld_cache)])

        certs = Path("/etc/ssl/certs")
        if certs.is_dir():
            command.extend(["--dir", "/etc/ssl"])
            command.extend(["--ro-bind", str(certs), "/etc/ssl/certs"])

        command.extend(
            [
                "--proc",
                "/proc",
                "--dev",
                "/dev",
                "--tmpfs",
                "/plugin-tmp",
                "--dir",
                "/plugin",
                "--ro-bind",
                str(plugin_root),
                "/plugin",
                "--chdir",
                "/plugin",
                "--setenv",
                "HOME",
                "/plugin-tmp",
                "--setenv",
                "TMPDIR",
                "/plugin-tmp",
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "PYTHONPATH",
                "/plugin",
                "--setenv",
                "PYTHONNOUSERSITE",
                "1",
                "--setenv",
                "PYTHONDONTWRITEBYTECODE",
                "1",
                "--",
                sys.executable,
                f"/plugin/{entry_relative}",
            ]
        )
        return command

    def execute(self, context: dict) -> dict:
        """Execute a verified immutable snapshot with bounded input and output."""
        snapshot_context = tempfile.TemporaryDirectory(prefix="shadow313-plugin-")
        try:
            snapshot_root = Path(snapshot_context.name) / "plugin"
            source_root = self.manifest.path.resolve()
            shutil.copytree(source_root, snapshot_root, symlinks=True)
            manifest = PluginManifest(snapshot_root)
            validation_errors = manifest.validate()
            if validation_errors:
                return {
                    "plugin": self.manifest.name,
                    "status": "invalid_entry",
                    "reason": "; ".join(validation_errors),
                }

            requested_hook = context.get("hook")
            if requested_hook and requested_hook not in manifest.hooks:
                return {
                    "plugin": self.manifest.name,
                    "status": "hook_not_allowed",
                    "reason": (
                        "Verified plugin snapshot does not declare "
                        f"the requested hook '{requested_hook}'"
                    ),
                }

            if self.require_signed:
                verification = self.signer.verify(snapshot_root)
                if not verification.get("valid"):
                    return {
                        "plugin": self.manifest.name,
                        "status": "signature_invalid",
                        "reason": verification.get(
                            "reason",
                            "Plugin artifact signature is invalid",
                        ),
                    }

            scoped_context = self._build_scoped_context(context)
            input_json = json.dumps(scoped_context)
            if len(input_json.encode("utf-8")) > MAX_CONTEXT_BYTES:
                return {
                    "plugin": self.manifest.name,
                    "status": "rejected",
                    "reason": "Plugin context exceeds the configured size limit",
                }

            command = self._sandbox_command(manifest)
            if command is None:
                return {
                    "plugin": self.manifest.name,
                    "status": "sandbox_unavailable",
                    "reason": "bubblewrap is required; plugin code was not executed",
                }

            process_result = self._run_bounded(command, input_json)
            if process_result["status"] != "completed":
                return {
                    "plugin": self.manifest.name,
                    **process_result,
                }
            stdout = process_result["stdout"]
            if not stdout.strip():
                return {"plugin": self.manifest.name, "status": "no_output"}
            try:
                result = json.loads(stdout)
            except json.JSONDecodeError:
                return {
                    "plugin": self.manifest.name,
                    "status": "invalid_output",
                    "raw": stdout[:500],
                }
            if not isinstance(result, dict):
                return {
                    "plugin": self.manifest.name,
                    "status": "invalid_output",
                    "reason": "Plugin output must be a JSON object",
                }
            return result
        except subprocess.TimeoutExpired:
            return {
                "plugin": self.manifest.name,
                "status": "timeout",
                "error": f"Plugin exceeded {TIMEOUT}s timeout",
            }
        except (OSError, ValueError, TypeError) as exc:
            return {
                "plugin": self.manifest.name,
                "status": "error",
                "error": f"{type(exc).__name__}: {exc}",
            }
        finally:
            snapshot_context.cleanup()

    @staticmethod
    def _run_bounded(command: list[str], input_text: str) -> dict:
        """Drain both output pipes concurrently and terminate on bounded-output breach."""
        popen_options = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "bufsize": 0,
            "env": {
                "HOME": "/plugin-tmp",
                "LANG": "C.UTF-8",
                "PATH": "/usr/bin:/bin",
                "PYTHONNOUSERSITE": "1",
                "PYTHONDONTWRITEBYTECODE": "1",
                "SHADOW313_PLUGIN_MODE": "1",
                "TMPDIR": "/plugin-tmp",
            },
        }
        if os.name == "posix":
            popen_options["start_new_session"] = True
            popen_options["preexec_fn"] = PluginRunner._set_resource_limits
        elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
            popen_options["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        process = subprocess.Popen(command, **popen_options)
        stdout_buffer = bytearray()
        stderr_buffer = bytearray()
        overflow = threading.Event()

        def terminate_group() -> None:
            if os.name == "nt":
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
                return
            try:
                os.killpg(process.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
            except (ProcessLookupError, PermissionError):
                try:
                    process.kill()
                except ProcessLookupError:
                    pass

        def drain(stream, target: bytearray) -> None:
            try:
                while True:
                    chunk = stream.read(8192)
                    if not chunk:
                        return
                    if len(target) + len(chunk) > MAX_OUTPUT_BYTES:
                        overflow.set()
                        terminate_group()
                        return
                    target.extend(chunk)
            finally:
                stream.close()

        def send_input() -> None:
            stdin = process.stdin
            if stdin is None:
                return
            try:
                stdin.write(input_text.encode("utf-8"))
                stdin.close()
            except (BrokenPipeError, OSError):
                try:
                    stdin.close()
                except OSError:
                    pass

        readers = [
            threading.Thread(
                target=drain,
                args=(process.stdout, stdout_buffer),
                daemon=True,
            ),
            threading.Thread(
                target=drain,
                args=(process.stderr, stderr_buffer),
                daemon=True,
            ),
        ]
        for reader in readers:
            reader.start()
        writer = threading.Thread(target=send_input, daemon=True)
        writer.start()

        timed_out = False
        try:
            process.wait(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            timed_out = True
            terminate_group()
            process.wait()
        writer.join(timeout=1)
        for reader in readers:
            reader.join(timeout=1)

        if overflow.is_set():
            return {
                "status": "rejected",
                "reason": "Plugin stdout or stderr exceeded the configured size limit",
            }
        if timed_out:
            return {
                "status": "timeout",
                "error": f"Plugin exceeded {TIMEOUT}s timeout",
            }
        stdout = bytes(stdout_buffer).decode("utf-8", errors="replace")
        stderr = bytes(stderr_buffer).decode("utf-8", errors="replace")
        if process.returncode != 0:
            return {
                "status": "error",
                "error": stderr[:500],
            }
        return {"status": "completed", "stdout": stdout}

    @staticmethod
    def _set_resource_limits() -> None:
        """Apply conservative Linux process, memory, CPU, file, and descriptor limits."""
        import resource

        def apply(limit_name: str, soft_target: int, hard_target: int) -> None:
            limit = getattr(resource, limit_name, None)
            if limit is None:
                return
            current_soft, current_hard = resource.getrlimit(limit)
            hard = hard_target if current_hard == resource.RLIM_INFINITY else min(hard_target, current_hard)
            soft = min(soft_target, hard)
            resource.setrlimit(limit, (soft, hard))

        apply("RLIMIT_CPU", 20, 25)
        apply("RLIMIT_AS", 512 * 1024 * 1024, 512 * 1024 * 1024)
        apply("RLIMIT_FSIZE", 10 * 1024 * 1024, 10 * 1024 * 1024)
        apply("RLIMIT_NOFILE", 64, 64)
        apply("RLIMIT_NPROC", 32, 32)
        apply("RLIMIT_CORE", 0, 0)
        apply("RLIMIT_MEMLOCK", 0, 0)

    @staticmethod
    def _build_scoped_context(context: dict) -> dict:
        allowed_keys = {
            "session_id",
            "target",
            "module",
            "hook",
            "module_output",
            "timestamp",
            "plugin_config",
        }
        return {key: value for key, value in context.items() if key in allowed_keys}

    def install_requirements(self) -> tuple[bool, str]:
        """Never install plugin dependencies into the host Python environment."""
        if not self.manifest.requires:
            return True, "No requirements"
        return (
            False,
            "Plugin dependency installation is disabled in the host environment; "
            "build dependencies into a dedicated, isolated plugin image instead.",
        )
