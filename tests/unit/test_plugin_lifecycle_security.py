"""Regression tests for plugin path containment and fail-closed execution."""

import os
import sys
from pathlib import Path

import pytest
import yaml

from shadow313.modules.plugins.manifest import PluginManifest
from shadow313.modules.plugins.manager import PluginRegistry, PluginScaffolder
from shadow313.modules.plugins.runner import PluginRunner
from shadow313.modules.plugins.signing import PluginArtifactSigner


def _plugin(path: Path, *, name: str = "safe-plugin", entry: str = "plugin.py") -> Path:
    path.mkdir(parents=True, exist_ok=True)
    (path / "plugin.yaml").write_text(
        (
            f"name: {name}\nversion: 1.0.0\nhooks:\n  - recon.post\n"
            f"entry: {entry}\nrequires: []\n"
        ),
        encoding="utf-8",
    )
    (path / "plugin.py").write_text("print('{}')\n", encoding="utf-8")
    return path


def test_manifest_rejects_parent_directory_entry(tmp_path):
    plugin = _plugin(tmp_path / "plugin", entry="../outside.py")

    errors = PluginManifest(plugin).validate()

    assert any("unsafe path" in error.lower() for error in errors)


def test_manifest_rejects_absolute_entry(tmp_path):
    plugin = _plugin(tmp_path / "plugin", entry=str(tmp_path / "outside.py"))

    errors = PluginManifest(plugin).validate()

    assert any("relative plugin-local path" in error.lower() for error in errors)


def test_manifest_rejects_plugin_name_path_traversal(tmp_path):
    plugin = _plugin(tmp_path / "plugin", name="../outside")

    errors = PluginManifest(plugin).validate()

    assert any("simple" in error.lower() for error in errors)


def test_manifest_rejects_entry_symlink_escape(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    outside = tmp_path / "outside.py"
    outside.write_text("print('outside')\n", encoding="utf-8")
    (plugin / "plugin.py").unlink()
    (plugin / "plugin.py").symlink_to(outside)

    errors = PluginManifest(plugin).validate()

    assert errors


def test_install_does_not_overwrite_existing_plugin(tmp_path):
    root = tmp_path / "installed"
    registry = PluginRegistry(str(root), require_signed=False)
    source = _plugin(tmp_path / "source")
    existing = root / "safe-plugin"
    existing.mkdir()
    sentinel = existing / "preserve.txt"
    sentinel.write_text("keep", encoding="utf-8")

    ok, message = registry.install(str(source))

    assert not ok
    assert "already exists" in message
    assert sentinel.read_text(encoding="utf-8") == "keep"


def test_remove_rejects_traversal_and_preserves_outside_files(tmp_path):
    root = tmp_path / "installed"
    registry = PluginRegistry(str(root), require_signed=False)
    outside = tmp_path / "important.txt"
    outside.write_text("preserve", encoding="utf-8")

    ok, _ = registry.remove("../important")

    assert not ok
    assert outside.read_text(encoding="utf-8") == "preserve"


def test_plugin_runner_fails_closed_without_bubblewrap(tmp_path, monkeypatch):
    plugin = PluginManifest(_plugin(tmp_path / "plugin"))
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin.path)
    monkeypatch.setattr("shadow313.modules.plugins.runner.shutil.which", lambda _: None)

    result = PluginRunner(plugin, signer=signer).execute({"session_id": "test"})

    assert result["status"] == "sandbox_unavailable"
    assert "not executed" in result["reason"]


def test_plugin_dependencies_are_not_installed_into_host_python(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    manifest_path = plugin / "plugin.yaml"
    manifest_path.write_text(
        "name: safe-plugin\nversion: 1.0.0\nhooks: []\nentry: plugin.py\n"
        "requires:\n  - untrusted-package\n",
        encoding="utf-8",
    )
    runner = PluginRunner(PluginManifest(plugin))

    ok, message = runner.install_requirements()

    assert not ok
    assert "isolated plugin image" in message



def test_plugin_artifact_signature_covers_all_files(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")

    signed = signer.sign(plugin)
    assert signed["valid"] is True
    assert signer.verify(plugin)["valid"] is True

    (plugin / "plugin.py").write_text("print('tampered')\\n", encoding="utf-8")
    verification = signer.verify(plugin)

    assert verification["valid"] is False
    assert "content hash mismatch" in verification["reason"]


def test_require_signed_registry_rejects_unsigned_plugin(tmp_path):
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    registry = PluginRegistry(
        str(tmp_path / "installed"), require_signed=True, signer=signer
    )
    source = _plugin(tmp_path / "source")

    ok, message = registry.install(str(source))

    assert not ok
    assert "signature is missing or invalid" in message


def test_require_signed_registry_installs_verified_artifact(tmp_path):
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    registry = PluginRegistry(
        str(tmp_path / "installed"), require_signed=True, signer=signer
    )
    source = _plugin(tmp_path / "source")
    signer.sign(source)

    ok, message = registry.install(str(source))

    assert ok
    assert "installed" in message
    assert signer.verify(tmp_path / "installed" / "safe-plugin")["valid"] is True



def test_plugin_scaffold_rejects_author_yaml_injection(tmp_path):
    scaffolder = PluginScaffolder(str(tmp_path / "plugins"))

    try:
        scaffolder.create("safe-plugin", author="trusted\nhooks: [ask.pre]")
    except ValueError as exc:
        assert "printable characters" in str(exc)
    else:
        raise AssertionError("newline in plugin author must be rejected")


def test_plugin_scaffold_quotes_yaml_author_value(tmp_path):
    scaffolder = PluginScaffolder(str(tmp_path / "plugins"))

    path = scaffolder.create("safe-plugin", author="Research: Team \"NEXUS\"")

    manifest = (path / "plugin.yaml").read_text(encoding="utf-8")
    assert 'author: "Research: Team \\"NEXUS\\""' in manifest



def test_plugin_runner_rejects_unsigned_artifact_before_execution(
    tmp_path,
    monkeypatch,
):
    plugin = PluginManifest(_plugin(tmp_path / "plugin"))
    monkeypatch.setattr(
        "shadow313.modules.plugins.runner.shutil.which",
        lambda _: "bwrap",
    )

    result = PluginRunner(plugin).execute({"session_id": "test"})

    assert result["status"] == "signature_invalid"



def test_discovery_evicts_plugin_after_artifact_tampering(tmp_path):
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    registry = PluginRegistry(
        str(tmp_path / "installed"),
        require_signed=True,
        signer=signer,
    )
    source = _plugin(tmp_path / "source")
    signer.sign(source)
    ok, _ = registry.install(str(source))
    assert ok is True
    assert [item.name for item in registry.discover()] == ["safe-plugin"]
    assert registry.enable("safe-plugin") is True

    installed_entry = registry.plugins_dir / "safe-plugin" / "plugin.py"
    installed_entry.write_text("print('tampered')\\n", encoding="utf-8")

    assert registry.discover() == []
    assert registry.get_enabled() == []
    assert registry.list_all() == []



def test_plugin_scaffold_writes_valid_yaml_without_leading_backslash(tmp_path):
    scaffolder = PluginScaffolder(str(tmp_path / "plugins"))
    path = scaffolder.create("fresh-plugin")
    manifest_text = (path / "plugin.yaml").read_text(encoding="utf-8")

    assert not manifest_text.startswith("\\")
    assert yaml.safe_load(manifest_text)["name"] == "fresh-plugin"


def test_discovery_skips_malformed_yaml_without_aborting(tmp_path):
    plugins_dir = tmp_path / "plugins"
    broken = plugins_dir / "broken-plugin"
    broken.mkdir(parents=True)
    (broken / "plugin.yaml").write_text("name: [unterminated\n", encoding="utf-8")
    registry = PluginRegistry(str(plugins_dir), require_signed=False)

    assert registry.discover() == []
    assert registry.list_all() == []


def test_signature_verification_rejects_non_object_json(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin)
    (plugin / "plugin.shadow313sig").write_text("[]", encoding="utf-8")

    result = signer.verify(plugin)

    assert result["valid"] is False
    assert "JSON object" in result["reason"]


def test_sandbox_mounts_merged_usr_runtime_aliases(tmp_path, monkeypatch):
    from shadow313.modules.plugins import runner as runner_module

    plugin = PluginManifest(_plugin(tmp_path / "plugin"))
    monkeypatch.setattr(runner_module.sys, "platform", "linux")
    monkeypatch.setattr(runner_module.shutil, "which", lambda _: "/usr/bin/bwrap")

    command = PluginRunner(plugin, require_signed=False)._sandbox_command()

    assert command is not None
    assert ["--cap-drop", "ALL"] == command[command.index("--cap-drop") : command.index("--cap-drop") + 2]
    if Path("/lib").is_symlink():
        expected = ["--ro-bind", str(Path("/lib").resolve()), "/lib"]
        assert any(
            command[index : index + 3] == expected
            for index in range(len(command) - 2)
        )
    if Path("/lib64").is_symlink() and Path("/lib64").exists():
        expected = ["--ro-bind", str(Path("/lib64").resolve()), "/lib64"]
        assert any(
            command[index : index + 3] == expected
            for index in range(len(command) - 2)
        )


@pytest.mark.skipif(os.name != "posix", reason="resource-limited subprocess setup is POSIX-only")
def test_plugin_runner_bounds_stdout_and_stderr(tmp_path):
    from shadow313.modules.plugins.runner import PluginRunner

    stdout = PluginRunner._run_bounded(
        [sys.executable, "-c", "import sys; sys.stdout.write('x' * 1000000)"],
        "",
    )
    stderr = PluginRunner._run_bounded(
        [sys.executable, "-c", "import sys; sys.stderr.write('x' * 1000000)"],
        "",
    )

    assert stdout["status"] == "rejected"
    assert stderr["status"] == "rejected"


def test_plugin_runner_rejects_hook_missing_from_verified_snapshot(tmp_path):
    plugin_path = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin_path)
    cached_manifest = PluginManifest(plugin_path)

    (plugin_path / "plugin.yaml").write_text(
        "name: safe-plugin\nversion: 1.0.0\nhooks:\n  - vuln.post\n"
        "entry: plugin.py\nrequires: []\n",
        encoding="utf-8",
    )
    signer.sign(plugin_path)

    result = PluginRunner(cached_manifest, signer=signer).execute(
        {"hook": "recon.post", "session_id": "test"}
    )

    assert result["status"] == "hook_not_allowed"
    assert "Verified plugin snapshot" in result["reason"]



@pytest.mark.skipif(os.name != "posix", reason="bubblewrap execution is Linux-only")
def test_plugin_runner_executes_a_verified_snapshot(tmp_path, monkeypatch):
    from shadow313.modules.plugins.runner import PluginRunner

    plugin_path = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin_path)
    manifest = PluginManifest(plugin_path)
    runner = PluginRunner(manifest, signer=signer)
    observed = {}

    def command_for_snapshot(snapshot_manifest):
        observed["snapshot_entry"] = snapshot_manifest.entry_path.read_text(
            encoding="utf-8"
        )
        (plugin_path / "plugin.py").write_text(
            "print('changed after snapshot')\n",
            encoding="utf-8",
        )
        return [
            sys.executable,
            "-c",
            "import json; print(json.dumps({'status': 'completed'}))",
        ]

    monkeypatch.setattr(runner, "_sandbox_command", command_for_snapshot)
    result = runner.execute({"session_id": "snapshot-test"})

    assert observed["snapshot_entry"] == "print('{}')\n"
    assert result["status"] == "completed"


def test_install_collision_does_not_delete_concurrent_plugin(tmp_path, monkeypatch):
    import shutil

    root = tmp_path / "installed"
    registry = PluginRegistry(str(root), require_signed=False)
    source = _plugin(tmp_path / "source")
    destination = root / "safe-plugin"

    def concurrent_install(*args, **kwargs):
        destination.mkdir(parents=True)
        sentinel = destination / "concurrent.txt"
        sentinel.write_text("other installer", encoding="utf-8")
        raise FileExistsError(destination)

    monkeypatch.setattr(shutil, "copytree", concurrent_install)
    ok, message = registry.install(str(source))

    assert not ok
    assert "already exists" in message
    assert (destination / "concurrent.txt").read_text(
        encoding="utf-8"
    ) == "other installer"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="FIFO creation requires POSIX")
def test_plugin_signer_rejects_special_files(tmp_path):
    plugin_path = _plugin(tmp_path / "plugin")
    os.mkfifo(plugin_path / "plugin-channel")
    signer = PluginArtifactSigner(tmp_path / "signing.key")

    with pytest.raises(ValueError, match="non-regular file"):
        signer.sign(plugin_path)


def test_plugin_discovery_rejects_manifest_directory_name_mismatch(tmp_path):
    root = tmp_path / "plugins"
    root.mkdir()
    source = _plugin(tmp_path / "source", name="declared-name")
    destination = root / "directory-name"
    import shutil

    shutil.copytree(source, destination)
    registry = PluginRegistry(str(root), require_signed=False)

    assert registry.discover() == []
    assert registry.get_enabled() == []


def test_plugin_signature_policy_requires_a_boolean():
    from shadow313.modules.plugins.manager import plugin_require_signed

    assert plugin_require_signed({}) is True
    assert plugin_require_signed({"require_signed": True}) is True
    assert plugin_require_signed({"require_signed": False}) is False

    for invalid in (None, "false", 0, 1, []):
        with pytest.raises(
            ValueError, match="plugins.require_signed must be a boolean"
        ):
            plugin_require_signed({"require_signed": invalid})


@pytest.mark.parametrize("module_name", ["manager", "signer"])
def test_plugin_entrypoints_reject_null_signature_policy(tmp_path, module_name):
    from types import SimpleNamespace

    from shadow313.modules.plugins.plugins import PluginManager
    from shadow313.modules.plugins.signing import PluginSignerModule

    class Config:
        def get(self, key, default=None):
            if key == "plugins":
                return {"dir": str(tmp_path / "plugins"), "require_signed": None}
            return default

    kernel = SimpleNamespace(
        config=Config(),
        out=SimpleNamespace(),
        session=SimpleNamespace(id="test"),
    )
    module = PluginManager if module_name == "manager" else PluginSignerModule

    with pytest.raises(ValueError, match="plugins.require_signed must be a boolean"):
        module(kernel)


@pytest.mark.parametrize("invalid", [None, "false", 0, 1, []])
def test_plugin_registry_rejects_non_boolean_signature_policy(tmp_path, invalid):
    with pytest.raises(ValueError, match="plugins.require_signed must be a boolean"):
        PluginRegistry(str(tmp_path / "plugins"), require_signed=invalid)

def test_plugin_runner_rejects_non_boolean_signature_policy(tmp_path):
    manifest = PluginManifest(_plugin(tmp_path / "plugin"))
    with pytest.raises(ValueError, match="require_signed must be a boolean"):
        PluginRunner(manifest, require_signed="false")

def test_plugin_signature_policy_rejects_non_object_config():
    from shadow313.modules.plugins.manager import plugin_require_signed
    with pytest.raises(ValueError, match="plugins configuration must be an object"):
        plugin_require_signed(None)
@pytest.mark.skipif(os.name != "posix", reason="POSIX key permission checks are platform-specific")
def test_plugin_signer_rejects_group_or_world_readable_key(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin)
    signer.key_path.chmod(0o644)
    result = signer.verify(plugin)
    assert result["valid"] is False
    assert "permissions must be 0600" in result["reason"]

def test_plugin_signer_rejects_symlink_key_file(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    real_key = tmp_path / "real.key"
    real_key.write_bytes(b"k" * 32)
    linked_key = tmp_path / "linked.key"
    linked_key.symlink_to(real_key)
    signer = PluginArtifactSigner(linked_key)
    with pytest.raises(ValueError, match="must not be a symlink"):
        signer.sign(plugin)

def test_plugin_signer_rejects_oversized_key_file(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    key_path = tmp_path / "signing.key"
    key_path.write_bytes(b"k" * 4097)
    key_path.chmod(0o600)
    signer = PluginArtifactSigner(key_path)
    with pytest.raises(ValueError, match="exceeds 4 KiB"):
        signer.sign(plugin)

def test_plugin_signer_rejects_symlinked_signature_file(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    signer.sign(plugin)
    signature = plugin / "plugin.shadow313sig"
    signature.unlink()
    outside = tmp_path / "outside.sig"
    outside.write_text("{}", encoding="utf-8")
    signature.symlink_to(outside)
    result = signer.verify(plugin)
    assert result["valid"] is False
    assert "must not be a symlink" in result["reason"]
@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permission checks are platform-specific")
def test_plugin_signer_rejects_insecure_key_directory(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    key_dir = tmp_path / "key-dir"
    key_dir.mkdir(mode=0o700)
    key_path = key_dir / "signing.key"
    key_path.write_bytes(b"k" * 32)
    key_path.chmod(0o600)
    key_dir.chmod(0o755)
    signer = PluginArtifactSigner(key_path)
    result = signer.verify(plugin)
    assert result["valid"] is False
    assert "directory permissions must be 0700" in result["reason"]
@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and mode checks are platform-specific")
def test_plugin_signer_rejects_group_world_writable_artifact_root(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    plugin.chmod(0o777)
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    with pytest.raises(ValueError, match="artifact root must not be group/world writable"):
        signer.sign(plugin)

@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and mode checks are platform-specific")
def test_plugin_signer_rejects_group_world_writable_artifact_file(tmp_path):
    plugin = _plugin(tmp_path / "plugin")
    (plugin / "plugin.py").chmod(0o666)
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    with pytest.raises(ValueError, match="Plugin file is group/world writable"):
        signer.sign(plugin)
def test_plugin_signer_rejects_oversized_environment_key(tmp_path, monkeypatch):
    plugin = _plugin(tmp_path / "plugin")
    monkeypatch.setenv("SHADOW313_PLUGIN_SIGNING_KEY", "x" * 4097)
    signer = PluginArtifactSigner(tmp_path / "signing.key")
    with pytest.raises(ValueError, match="between 32 bytes and 4 KiB"):
        signer.sign(plugin)