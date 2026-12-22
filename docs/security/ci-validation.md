# CI Validation Contract

The primary Python CI workflow uses full Git history for changed-file comparison and includes every changed `.py` path in Ruff, Black, and MyPy checks. It does not restrict lint coverage to the `shadow313/` package, so changes under `shadow313_platform/`, SDKs, tooling, and tests are included.

Push and pull-request runs are queued rather than cancelled mid-validation. The workflow covers:
- Python 3.11 and 3.12 unit suites;
- ShiatoAli PostgreSQL integration tests;
- SentinelOS API bridge tests;
- Bandit high-severity threshold and pip-audit;
- wheel/source distribution build and twine validation;
- Docker Compose, Nginx, and container build checks.

A workflow being queued or started is not a pass. Release decisions require a completed successful run for the exact commit being released.
