"""X.509 certificate quantum auditor with explicit partial/error outcomes."""
from __future__ import annotations

import subprocess
from pathlib import Path

from .quantum_data import classify_algorithm


class CertificateAuditor:
    def audit_file(self, cert_path: str) -> dict:
        """Audit a PEM certificate, using OpenSSL only if cryptography is absent."""
        try:
            from cryptography import x509
            from cryptography.hazmat.backends import default_backend

            with open(cert_path, "rb") as certificate_file:
                data = certificate_file.read()
            cert = x509.load_pem_x509_certificate(data, default_backend())
            return self._analyse_crypto_cert(cert)
        except ImportError:
            return self._openssl_audit(cert_path)
        except Exception as exc:
            return {
                "status": "error",
                "error_type": type(exc).__name__,
                "path": cert_path,
                "findings": [],
            }

    def _analyse_crypto_cert(self, cert) -> dict:
        """Return certificate metadata and mark unsupported analysis as partial."""
        pub_key = cert.public_key()
        key_type = type(pub_key).__name__
        key_size = getattr(pub_key, "key_size", None)
        findings = []
        analysis_errors = []
        algo_name = key_type.upper()

        if "RSA" in algo_name:
            info = classify_algorithm("RSA")
            findings.append(
                {
                    "algorithm": f"RSA-{key_size}",
                    "quantum": info["vuln"],
                    "reason": info["reason"],
                    "replace": info["replace"],
                }
            )
        elif "EC" in algo_name or "ELLIPTIC" in algo_name:
            info = classify_algorithm("ECDSA")
            findings.append(
                {
                    "algorithm": f"ECDSA ({key_size}-bit)",
                    "quantum": info["vuln"],
                    "reason": info["reason"],
                    "replace": info["replace"],
                }
            )

        try:
            sig_hash = cert.signature_hash_algorithm
        except Exception as exc:
            analysis_errors.append(
                {
                    "check": "signature_hash",
                    "status": "error",
                    "error_type": type(exc).__name__,
                }
            )
        else:
            if sig_hash:
                hash_info = classify_algorithm(sig_hash.name.upper())
                if hash_info["vuln"] != "SAFE":
                    findings.append(
                        {
                            "algorithm": sig_hash.name,
                            "quantum": hash_info["vuln"],
                            "reason": hash_info["reason"],
                            "replace": hash_info["replace"],
                        }
                    )

        return {
            "status": "partial" if analysis_errors else "complete",
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "not_before": str(cert.not_valid_before_utc),
            "not_after": str(cert.not_valid_after_utc),
            "key_type": key_type,
            "key_size": key_size,
            "findings": findings,
            "analysis_errors": analysis_errors,
        }

    def _openssl_audit(self, cert_path: str) -> dict:
        """Use OpenSSL text output as a partial fallback, never as full validation."""
        try:
            output = subprocess.check_output(
                ["openssl", "x509", "-in", cert_path, "-noout", "-text"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=10,
            )
        except (
            OSError,
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
        ) as exc:
            return {
                "status": "error",
                "method": "openssl_text_fallback",
                "error_type": type(exc).__name__,
                "path": cert_path,
                "findings": [],
            }

        findings = []
        for line in output.splitlines():
            for algorithm in (
                "sha1WithRSAEncryption",
                "md5WithRSAEncryption",
                "ecdsa-with-SHA256",
                "rsaEncryption",
            ):
                if algorithm.lower() in line.lower():
                    info = classify_algorithm(algorithm)
                    findings.append(
                        {
                            "algorithm": algorithm,
                            "quantum": info["vuln"],
                            "reason": info["reason"],
                            "replace": info["replace"],
                        }
                    )
        return {
            "status": "partial",
            "method": "openssl_text_fallback",
            "findings": findings,
            "analysis_errors": [
                {
                    "check": "certificate_metadata",
                    "status": "not_performed",
                    "reason": (
                        "OpenSSL text fallback performs heuristic algorithm matching only"
                    ),
                }
            ],
        }

    def audit_directory(self, dir_path: str) -> list[dict]:
        """Recursively audit certificate files; preserve per-file error outcomes."""
        results = []
        directory = Path(dir_path)
        for extension in ("*.pem", "*.crt", "*.cer", "*.der"):
            for cert_file in directory.rglob(extension):
                audit = self.audit_file(str(cert_file))
                audit["path"] = str(cert_file)
                results.append(audit)
        return results
