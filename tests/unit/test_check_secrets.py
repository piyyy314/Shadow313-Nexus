import hashlib
import importlib.util
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "check-secrets.py"
SPEC = importlib.util.spec_from_file_location("check_secrets", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError("Unable to load the secret scanner module.")
check_secrets = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(check_secrets)


class SecretScannerTests(unittest.TestCase):
    def test_detects_shadow313_jwt_secret_assignment_in_profile_backup(self):
        content = "$env:" + "SHADOW313_JWT_SECRET = " + repr("dummy-secret-value-1234")
        self.assertEqual(
            list(check_secrets.violations("logs/profile.ps1.bak", content, {})),
            [1],
        )

    def test_detects_api_key_assignment_in_github_workflow_path(self):
        content = "env:" + chr(10) + "  " + "SHADOW313_API_KEY: " + repr("dummy-api-key-value-1234")
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [2],
        )

    def test_detects_json_quoted_credential_key(self):
        content = "{" + '"client_secret": ' + repr("dummy-client-secret-value") + "}"
        self.assertEqual(
            list(check_secrets.violations("config/settings.json", content, {})),
            [1],
        )

    def test_detects_unquoted_dotenv_credential(self):
        content = "CLIENT_SECRET=" + "dummy-client-secret-value"
        self.assertEqual(
            list(check_secrets.violations(".env", content, {})),
            [1],
        )

    def test_checks_all_assignments_on_a_line(self):
        content = (
            "PRIVATE_KEY = "
            + repr("private_key")
            + "; client_secret = "
            + repr("dummy-client-secret-value")
        )
        self.assertEqual(
            list(check_secrets.violations("config/settings.py", content, {})),
            [1],
        )

    def test_detects_token_in_generated_tracked_tree(self):
        content = "access_token = " + repr("dummy-access-token-value")
        path = "shadow313-pytest-recovery-fixture/config.py"
        self.assertEqual(list(check_secrets.violations(path, content, {})), [1])

    def test_dynamic_secret_reference_is_not_treated_as_literal(self):
        content = "SHADOW313_API_KEY = " + repr("${{ secrets.SHADOW313_API_KEY }}")
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [],
        )

    def test_literal_identifier_label_is_not_exempted_from_credential_scan(self):
        line = "PRIVATE_KEY = " + repr("private_key")
        self.assertEqual(list(check_secrets.violations("shadow313_sdk/models.py", line, {})), [1])

    def test_detects_short_nonempty_credential_values(self):
        for path, content in (
            ("config/settings.json", '"client_secret": "short"'),
            (".env.test", "API_KEY=short"),
            ("config/settings.yml", "client_secret: short"),
        ):
            with self.subTest(path=path):
                self.assertEqual(
                    list(check_secrets.violations(path, content, {})),
                    [1],
                )

    def test_detects_unquoted_dotenv_and_yaml_credentials(self):
        cases = (
            (".env.test", "client_secret=synthetic-test-value"),
            ("config/settings.yml", "client_secret: synthetic-test-value"),
            ("config/settings.json", '"client_secret": "synthetic-test-value"'),
        )
        for path, content in cases:
            with self.subTest(path=path, content=content):
                self.assertEqual(
                    list(check_secrets.violations(path, content, {})),
                    [1],
                )

    def test_multiple_assignments_on_one_line_are_all_examined(self):
        api_key_name = "API" + "_KEY"
        client_secret_name = "CLIENT" + "_SECRET"
        content = (
            api_key_name
            + " = "
            + repr("${{ secrets.API_KEY }}")
            + "; "
            + client_secret_name
            + " = "
            + repr("literal-secret-value")
        )
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [1],
        )

    def test_dynamic_reference_with_literal_suffix_is_detected(self):
        content = "SHADOW313_API_KEY = " + repr("${{ secrets.SHADOW313_API_KEY }}-suffix")
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [1],
        )

    def test_known_openssl_random_generator_is_dynamic(self):
        content = "SHADOW313_API_KEY=" + repr("$(openssl rand -hex 32)")
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [],
        )

    def test_arbitrary_shell_substitution_is_not_exempted(self):
        content = "SHADOW313_API_KEY=" + repr("$(echo hardcoded-secret-value)")
        self.assertEqual(
            list(check_secrets.violations(".github/workflows/ci.yml", content, {})),
            [1],
        )

    def test_fixture_exception_is_exact_path_and_line_fingerprint(self):
        line = "api_key = " + repr("synthetic-fixture-value")
        digest = hashlib.sha256(line.encode()).hexdigest()
        fixtures = {"tests/fixtures/config.py": [digest]}
        self.assertEqual(
            list(check_secrets.violations("tests/fixtures/config.py", line, fixtures)),
            [],
        )
        self.assertEqual(
            list(check_secrets.violations("tests/other.py", line, fixtures)),
            [1],
        )

    def test_nul_byte_does_not_hide_ascii_credential(self):
        target = self.enterContext(__import__("tempfile").TemporaryDirectory())
        binary = Path(target) / "binary.dat"
        binary.write_bytes(b"\x00access_token = 'dummy-access-token-value'")
        content = check_secrets.read_tracked_text(binary)
        self.assertEqual(
            list(check_secrets.violations("binary.dat", content, {})),
            [1],
        )

    def test_scanner_does_not_match_its_own_rule_definitions(self):
        self.assertEqual(
            list(check_secrets.violations("scripts/check-secrets.py", SCRIPT.read_text(), {})),
            [],
        )


if __name__ == "__main__":
    unittest.main()
