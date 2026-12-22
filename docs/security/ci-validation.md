# CI Validation Contract

The primary Python CI workflow now discovers every changed `.py` file across the repository, including `shadow313/`, `shadow313_platform/`, SDKs, `nexus_toolkit/`, and tests, then runs targeted Ruff, Black, and MyPy checks.

The workflow now queues runs rather than cancelling in-flight validation on the same ref. This prevents rapid commits from silently aborting tests, PostgreSQL integration, security scans, and package builds.

The broader validation workflow includes:
- Python 3.11 and 3.12 unit suites;
- ShiatoAli PostgreSQL integration tests;
- SentinelOS API bridge tests;
- Bandit high-severity threshold and pip-audit;
- wheel/source distribution build and twine validation;
- Docker Compose, Nginx, and container build checks.

A workflow being queued or started is not a pass. Release decisions require a completed successful run for the exact commit being released.
