import hashlib
import importlib.util
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-secrets.py"
SPEC = importlib.util.spec_from_file_location("check_secrets", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
check_secrets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_secrets)


def test_detects_shadow313_jwt_secret_assignment_in_profile_backup():
    content = "$env:" + "SHADOW313_" + "JWT_SECRET = " + repr("dummy-secret-value-1234")
    assert list(check_secrets.violations("logs/profile.ps1.bak", content, {})) == [1]


def test_detects_api_key_assignment_in_github_workflow_path():
    content = "env:\n  " + "SHADOW313_API_" + "KEY: " + repr("dummy-api-key-value-1234")
    assert list(
        check_secrets.violations(".github/workflows/ci.yml", content, {})
    ) == [2]


def test_detects_token_in_generated_tracked_tree():
    content = "access_" + "token = " + repr("dummy-access-token-value")
    path = "shadow313-pytest-recovery-fixture/config.py"
    assert list(check_secrets.violations(path, content, {})) == [1]


def test_fixture_exception_is_exact_path_and_line_fingerprint():
    line = "api_" + "key = " + repr("synthetic-fixture-value")
    digest = hashlib.sha256(line.encode()).hexdigest()
    fixtures = {"tests/fixtures/config.py": [digest]}
    assert list(
        check_secrets.violations("tests/fixtures/config.py", line, fixtures)
    ) == []
    assert list(check_secrets.violations("tests/other.py", line, fixtures)) == [1]


def test_dynamic_secret_references_are_not_literal_credentials():
    lines = [
        'API_KEY: "${{ secrets.SHADOW313_API_KEY }}"',
        'PASSWORD: "${SHIAATOALI_POSTGRES_PASSWORD:-local-test-password}"',
        'API_KEY: "$(python -c \'import secrets; print(secrets.token_urlsafe(32))\')"',
    ]
    assert all(
        list(check_secrets.violations(".github/workflows/ci.yml", line, {})) == []
        for line in lines
    )


def test_credential_enum_labels_are_not_secret_values():
    content = 'PRIVATE_KEY = "private_key"\nPASSWORD = "password"'
    assert list(check_secrets.violations("shadow313_sdk/models.py", content, {})) == []


def test_binary_tracked_file_is_skipped_without_path_exemption(tmp_path):
    target = tmp_path / "binary.dat"
    target.write_bytes(b"\x00\xffbinary")
    assert check_secrets.read_tracked_text(target) is None
