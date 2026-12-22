"""Cloudflare Pages route-map helpers shared by audits and regression tests."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWED_STATUSES = {"200", "301", "302", "307", "308"}


def read_redirects(root: Path = ROOT) -> dict[str, dict[str, str]]:
    """Parse the repository's authoritative Cloudflare Pages _redirects file."""
    rules: dict[str, dict[str, str]] = {}
    for number, raw in enumerate((root / "_redirects").read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError(f"_redirects:{number}: expected source destination status")
        source, destination, status = fields
        if not source.startswith("/"):
            raise ValueError(f"_redirects:{number}: source must start with /")
        if status not in ALLOWED_STATUSES:
            raise ValueError(f"_redirects:{number}: unsupported status {status}")
        if source in rules:
            raise ValueError(f"_redirects:{number}: duplicate source {source}")
        if source == "/api" or source.startswith("/api/"):
            raise ValueError(f"_redirects:{number}: API paths must use the Pages Function")
        rules[source] = {"destination": destination, "status": status}
    return rules


def resolve_static_target(path: str, root: Path = ROOT) -> Path:
    """Resolve a request path to its static file, honoring Pages aliases."""
    if not path.startswith("/"):
        raise ValueError("route path must be absolute")
    rules = read_redirects(root)
    rule = rules.get(path)
    if rule:
        destination = rule["destination"]
        relative = destination.lstrip("/") or "index.html"
    elif path == "/":
        relative = "index.html"
    else:
        relative = path.lstrip("/")
        if path.endswith("/"):
            relative += "index.html"
        elif not Path(relative).suffix and (root / relative / "index.html").is_file():
            relative = relative.rstrip("/") + "/index.html"
    return root / relative


def read_content_security_policy(root: Path = ROOT) -> str:
    """Return the single Content-Security-Policy value from Cloudflare _headers."""
    values = []
    for line in (root / "_headers").read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("content-security-policy:"):
            values.append(stripped.split(":", 1)[1].strip())
    if len(values) != 1:
        raise ValueError(f"expected exactly one Content-Security-Policy header, found {len(values)}")
    return values[0]
