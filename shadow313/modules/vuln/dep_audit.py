"""shadow313.modules.vuln.dep_audit — Dependency auditor for 5 package ecosystems."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

from .cve_db import CVEDatabase


class DependencyAuditor:
    PARSERS = {
        "requirements.txt": "_parse_requirements",
        "package.json": "_parse_package_json",
        "go.mod": "_parse_go_mod",
        "Gemfile.lock": "_parse_gemfile",
        "Cargo.toml": "_parse_cargo",
    }

    def __init__(self, db: CVEDatabase) -> None:
        """Use the supplied local CVE database for package-name searches."""
        self.db = db

    def audit_file(self, path: str) -> list[dict]:
        """Return CVE keyword matches for dependencies, ranked by descending CVSS score.

        Match package names without checking affected version ranges. Missing
        or unsupported files return an error record; file read and database
        errors propagate.
        """
        p = Path(path)
        if not p.exists():
            return [{"error": f"File not found: {path}"}]
        parser_method = self.PARSERS.get(p.name)
        if not parser_method:
            return [{"error": f"Unsupported file: {p.name}"}]
        self._reject_external_overrides(p)
        packages = getattr(self, parser_method)(p.read_text(encoding="utf-8"))
        findings = []
        for pkg, ver in packages.items():
            hits = self.db.search_by_keyword(pkg, limit=5)
            for h in hits:
                h["package"] = pkg
                h["version"] = ver
                h["dep_source"] = p.name
                findings.append(h)
        return sorted(findings, key=lambda x: x.get("cvss_v3", 0), reverse=True)

    @staticmethod
    def _reject_external_overrides(path: Path) -> None:
        """Fail closed on overrides living outside the audited manifest.

        Go applies ``replace`` directives from an applicable ``go.work``
        in the module directory or a parent; Cargo applies ``[patch]`` /
        ``[replace]`` from the workspace-root ``Cargo.toml`` and
        ``[patch]`` / ``paths`` from applicable ``.cargo/config.toml``
        (or legacy ``config``) files in parent directories. Auditing
        only the named manifest would silently miss the substituted
        source, so any such override refuses the audit.
        """
        resolved = path.resolve()
        if path.name == "go.mod":
            for directory in (resolved.parent, *resolved.parent.parents):
                work = directory / "go.work"
                if not work.is_file():
                    continue
                in_replace_block = False
                for raw in work.read_text(encoding="utf-8").splitlines():
                    line = raw.split("//", 1)[0].strip()
                    if in_replace_block:
                        if line == ")":
                            in_replace_block = False
                        elif line:
                            raise ValueError(
                                "go.work replace directives are not audited; "
                                "refusing an incomplete inventory"
                            )
                    elif line == "replace (":
                        in_replace_block = True
                    elif line.startswith("replace "):
                        raise ValueError(
                            "go.work replace directives are not audited; "
                            "refusing an incomplete inventory"
                        )
                # The nearest go.work is the applicable workspace file.
                break
        elif path.name == "Cargo.toml":
            for directory in resolved.parent.parents:
                root_manifest = directory / "Cargo.toml"
                if root_manifest.is_file():
                    data = tomllib.loads(root_manifest.read_text(encoding="utf-8"))
                    if isinstance(data, dict) and isinstance(data.get("workspace"), dict):
                        for section in ("patch", "replace"):
                            overrides = data.get(section, {})
                            if not isinstance(overrides, dict):
                                raise ValueError(
                                    f"workspace-root Cargo.toml [{section}] must be a table"
                                )
                            if overrides:
                                raise ValueError(
                                    f"workspace-root Cargo.toml [{section}] overrides "
                                    "are not audited; refusing an incomplete inventory"
                                )
            for directory in (resolved.parent, *resolved.parent.parents):
                for name in ("config.toml", "config"):
                    config = directory / ".cargo" / name
                    if not config.is_file():
                        continue
                    data = tomllib.loads(config.read_text(encoding="utf-8"))
                    if not isinstance(data, dict):
                        raise ValueError(".cargo config must contain a TOML table")
                    if data.get("patch") or data.get("paths"):
                        raise ValueError(
                            ".cargo config patch/paths overrides are not audited; "
                            "refusing an incomplete inventory"
                        )

    def _parse_requirements(self, text: str) -> dict[str, str]:
        """Parse supported pip requirement lines and reject unhandled directives."""
        packages: dict[str, str] = {}
        continued = ""
        supported_options = (
            "--index-url",
            "--extra-index-url",
            "--trusted-host",
            "--find-links",
            "--no-index",
            "--pre",
            "--only-binary",
            "--no-binary",
            "--prefer-binary",
            "--require-hashes",
            "--config-settings",
        )
        for raw_line in text.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.endswith("\\"):
                continued += line[:-1].rstrip() + " "
                continue
            line = continued + line
            continued = ""
            if line.startswith(supported_options):
                continue
            if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
                raise ValueError("Nested requirements/constraints must be resolved before auditing")
            if line.startswith(("-e ", "--editable ")):
                egg = re.search(r"#egg=([A-Za-z0-9_.-]+)", line)
                if not egg:
                    raise ValueError(f"Unsupported editable requirement: {line}")
                packages[egg.group(1).lower()] = "editable"
                continue
            line = re.sub(r"\s+#.*$", "", line)
            line = re.sub(r"\s+--hash=\S+", "", line).strip()
            match = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9_.-]*)(?:\[[A-Za-z0-9_,.-]+\])?"
                r"\s*(===|==|~=|!=|<=|>=|<|>)\s*([^\s;]+)(?:\s*;.*)?$",
                line,
            )
            if match:
                packages[match.group(1).lower()] = match.group(3)
                continue
            direct = re.match(
                r"^([A-Za-z0-9][A-Za-z0-9_.-]*)\s*@\s*\S+(?:\s*;.*)?$",
                line,
            )
            if direct:
                packages[direct.group(1).lower()] = "direct-url"
                continue
            if line.startswith("--hash="):
                continue
            raise ValueError(f"Unrecognized requirements.txt entry: {line}")
        if continued:
            raise ValueError("requirements.txt ends with an incomplete line continuation")
        return packages

    def _parse_package_json(self, text: str) -> dict[str, str]:
        """Extract all dependency sections; malformed manifests raise instead of looking clean."""
        data = json.loads(text)
        if not isinstance(data, dict):
            raise ValueError("package.json must contain a JSON object")

        packages: dict[str, str] = {}
        for section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            entries = data.get(section, {})
            if not isinstance(entries, dict):
                raise ValueError(f"package.json {section} must be a JSON object")
            for name, version in entries.items():
                if not isinstance(name, str) or not isinstance(version, str):
                    raise ValueError(
                        f"package.json {section} entries must map string names to string versions"
                    )
                packages[name.lower()] = version
        return packages

    def _parse_go_mod(self, text: str) -> dict[str, str]:
        """Parse Go module requirements and reject malformed directives/blocks."""
        packages: dict[str, str] = {}
        module_seen = False
        block_directive: str | None = None

        def parse_requirement(value: str) -> tuple[str, str]:
            match = re.fullmatch(
                r"(\S+)\s+(v[0-9][A-Za-z0-9.+-]*)(?:\s+//\s*indirect)?",
                value.strip(),
            )
            if not match:
                raise ValueError(f"Malformed go.mod require entry: {value}")
            return match.group(1).split("/")[-1].lower(), match.group(2)

        def validate_auxiliary(directive: str, value: str) -> None:
            value = value.strip()
            if directive == "exclude":
                tokens = value.split()
                if len(tokens) != 2 or not tokens[1].startswith("v"):
                    raise ValueError(f"Malformed go.mod exclude directive: {value}")
            elif directive == "replace":
                sides = value.split("=>")
                if len(sides) != 2:
                    raise ValueError(f"Malformed go.mod replace directive: {value}")
                for side in sides:
                    tokens = side.split()
                    if len(tokens) not in {1, 2}:
                        raise ValueError(f"Malformed go.mod replace target: {side}")
                    if len(tokens) == 2 and not tokens[1].startswith("v"):
                        raise ValueError(f"Malformed go.mod replace version: {side}")
                raise ValueError(
                    "go.mod replace directives are not audited; refusing an incomplete inventory"
                )
            elif directive == "retract":
                if not re.fullmatch(
                    r"(?:v[0-9][A-Za-z0-9.+-]*|\[\s*v[0-9][A-Za-z0-9.+-]*\s*,\s*v[0-9][A-Za-z0-9.+-]*\s*\])",
                    value,
                ):
                    raise ValueError(f"Malformed go.mod retract directive: {value}")
            elif directive == "godebug":
                key, separator, setting = value.partition("=")
                if not separator or not key.strip() or not setting.strip():
                    raise ValueError(f"Malformed go.mod godebug directive: {value}")

        for raw_line in text.splitlines():
            line = raw_line.split("//", 1)[0].strip()
            if not line:
                continue
            if block_directive:
                if line == ")":
                    block_directive = None
                    continue
                if block_directive == "require":
                    name, version = parse_requirement(line)
                    packages[name] = version
                else:
                    validate_auxiliary(block_directive, line)
                continue

            if line in {"require (", "replace (", "exclude (", "retract (", "godebug ("}:
                block_directive = line.split()[0]
                continue
            if line.startswith("require "):
                name, version = parse_requirement(line[len("require ") :])
                packages[name] = version
                continue
            if line.startswith("module "):
                if module_seen or len(line.split()) != 2:
                    raise ValueError(f"Malformed go.mod module directive: {line}")
                module_seen = True
                continue
            if line.startswith("go "):
                if not re.fullmatch(r"go\s+\d+\.\d+(?:\.\d+)?", line):
                    raise ValueError(f"Malformed go.mod go directive: {line}")
                continue
            if line.startswith("toolchain "):
                if not re.fullmatch(r"toolchain\s+go\d+\.\d+(?:\.\d+)?", line):
                    raise ValueError(f"Malformed go.mod toolchain directive: {line}")
                continue
            for directive in ("replace", "exclude", "retract", "godebug"):
                if line.startswith(directive + " "):
                    validate_auxiliary(directive, line[len(directive) :])
                    break
            else:
                raise ValueError(f"Unrecognized go.mod directive: {line}")

        if block_directive:
            raise ValueError(f"go.mod has an unterminated {block_directive} block")
        if not module_seen:
            raise ValueError("go.mod is missing its module directive")
        return packages

    def _parse_gemfile(self, text: str) -> dict[str, str]:
        """Parse Bundler lockfile sections and reject malformed/unknown records."""
        packages: dict[str, str] = {}
        source_seen = False
        specs_seen = False
        in_specs = False
        current_section: str | None = None
        known_sections = {
            "GEM",
            "GIT",
            "PATH",
            "PLATFORMS",
            "DEPENDENCIES",
            "BUNDLED WITH",
            "RUBY VERSION",
            "CHECKSUMS",
            "PLUGIN SOURCE",
        }
        for raw_line in text.splitlines():
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped in known_sections:
                current_section = stripped
                source_seen = source_seen or stripped in {"GEM", "GIT", "PATH", "PLUGIN SOURCE"}
                in_specs = False
                continue
            if stripped == "specs:":
                if current_section not in {"GEM", "GIT", "PATH", "PLUGIN SOURCE"}:
                    raise ValueError("Gemfile.lock specs section has no source header")
                specs_seen = True
                in_specs = True
                continue

            indent = len(raw_line) - len(raw_line.lstrip(" "))
            if in_specs:
                if indent == 4:
                    match = re.fullmatch(r"([A-Za-z0-9_.-]+)\s+\(([^()]+)\)", stripped)
                    if not match:
                        raise ValueError(f"Malformed Gemfile.lock spec entry: {stripped}")
                    packages[match.group(1).lower()] = match.group(2)
                elif indent >= 6:
                    if not re.fullmatch(r"[A-Za-z0-9_.-]+(?:\s+\([^()]*\))?", stripped):
                        raise ValueError(f"Malformed Gemfile.lock dependency entry: {stripped}")
                else:
                    raise ValueError(f"Malformed Gemfile.lock specs indentation: {raw_line}")
                continue

            if current_section in {"GEM", "GIT", "PATH", "PLUGIN SOURCE"}:
                if indent != 2 or not re.fullmatch(
                    r"(?:remote|revision|branch|tag|ref|glob|path|source):\s*\S+",
                    stripped,
                ):
                    raise ValueError(
                        f"Malformed Gemfile.lock {current_section} metadata: {stripped}"
                    )
            elif current_section == "PLATFORMS":
                if indent != 2 or not re.fullmatch(r"[A-Za-z0-9_.-]+", stripped):
                    raise ValueError(f"Malformed Gemfile.lock platform: {stripped}")
            elif current_section == "DEPENDENCIES":
                if indent != 2 or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:\s+\([^()]+\))?", stripped):
                    raise ValueError(f"Malformed Gemfile.lock dependency: {stripped}")
            elif current_section == "BUNDLED WITH":
                if indent != 2 or not re.fullmatch(r"\d+(?:\.\d+){1,3}[A-Za-z0-9.-]*", stripped):
                    raise ValueError(f"Malformed Gemfile.lock Bundler version: {stripped}")
            elif current_section == "RUBY VERSION":
                if indent != 2 or not re.fullmatch(r"ruby\s+\S+", stripped):
                    raise ValueError(f"Malformed Gemfile.lock Ruby version: {stripped}")
            elif current_section == "CHECKSUMS":
                if indent != 2 or not re.fullmatch(
                    r"[A-Za-z0-9_.-]+\s+\([^()]+\)\s+sha256=[0-9a-fA-F]+",
                    stripped,
                ):
                    raise ValueError(f"Malformed Gemfile.lock checksum: {stripped}")
            else:
                raise ValueError(f"Unrecognized Gemfile.lock record: {stripped}")

        if not source_seen or not specs_seen:
            raise ValueError("Gemfile.lock is missing a GEM/GIT/PATH specs section")
        return packages

    def _parse_cargo(self, text: str) -> dict[str, str]:
        """Parse Cargo TOML dependency tables and reject malformed manifest data."""
        data = tomllib.loads(text)
        if not isinstance(data, dict):
            raise ValueError("Cargo.toml must contain a TOML table")
        for override_section in ("patch", "replace"):
            overrides = data.get(override_section, {})
            if not isinstance(overrides, dict):
                raise ValueError(f"Cargo.toml [{override_section}] must be a table")
            if overrides:
                raise ValueError(
                    f"Cargo.toml [{override_section}] overrides are not audited; "
                    "refusing an incomplete inventory"
                )

        packages: dict[str, str] = {}
        dependency_sections = ("dependencies", "dev-dependencies", "build-dependencies")

        def collect(section: object, label: str) -> None:
            if not isinstance(section, dict):
                raise ValueError(f"Cargo.toml {label} must be a table")
            for name, spec in section.items():
                if not isinstance(name, str):
                    raise ValueError(f"Cargo.toml {label} contains a non-string package name")
                if isinstance(spec, str):
                    version = spec
                elif isinstance(spec, dict):
                    version_value = spec.get("version")
                    if version_value is not None and not isinstance(version_value, str):
                        raise ValueError(f"Cargo.toml dependency {name} has a non-string version")
                    if isinstance(version_value, str):
                        version = version_value
                    elif spec.get("git") or spec.get("path") or spec.get("workspace") is True:
                        version = "git/path/workspace"
                    else:
                        raise ValueError(f"Cargo.toml dependency {name} has no version or source")
                else:
                    raise ValueError(f"Cargo.toml dependency {name} has an invalid specification")
                package_name = spec.get("package", name) if isinstance(spec, dict) else name
                if not isinstance(package_name, str):
                    raise ValueError(f"Cargo.toml dependency {name} has an invalid package name")
                packages[package_name.lower()] = version

        for section_name in dependency_sections:
            if section_name in data:
                collect(data[section_name], section_name)

        workspace = data.get("workspace", {})
        if not isinstance(workspace, dict):
            raise ValueError("Cargo.toml workspace must be a table")
        if "dependencies" in workspace:
            collect(workspace["dependencies"], "workspace.dependencies")

        target = data.get("target", {})
        if not isinstance(target, dict):
            raise ValueError("Cargo.toml target must be a table")
        for target_name, target_config in target.items():
            if not isinstance(target_config, dict):
                raise ValueError(f"Cargo.toml target {target_name} must be a table")
            for section_name in dependency_sections:
                if section_name in target_config:
                    collect(target_config[section_name], f"target.{target_name}.{section_name}")
        return packages
