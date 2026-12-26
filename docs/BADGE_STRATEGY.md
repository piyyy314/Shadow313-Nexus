# Badge Strategy

## Live (auto-update): Build Status, Tests, PyPI, OpenSSF, Snyk, Codecov
## Static (defensible, computed/labelled only): ML-DSA-65 signing (DW-1, via pqcrypto — not a FIPS-validated module), computed ATT&CK 40/50 detected-or-blocked · 49/50 detected-or-monitored
## Removed (overclaim): FIPS 140-3 Level 3, FIPS 140-3 Aligned, FedRAMP Moderate/High Ready — no FedRAMP authorization, sponsor, or 3PAO assessment exists; SLH-DSA is simulated, no ML-KEM, DW-2 HSM open

## Activate live badges:
- OpenSSF: securityscorecards.dev (5 min free)
- Snyk: snyk.io -> import repo (10 min free)
- Codecov: codecov.io -> connect GitHub (10 min free)
- PyPI: pip install twine && twine upload dist/*
