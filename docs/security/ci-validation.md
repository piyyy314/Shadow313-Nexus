# CI Validation Contract

The primary Python CI workflow currently uses a changed-file lint filter scoped to `shadow313/`. It does not yet include changed Python files under `shadow313_platform/`, `shadow313_sdk/`, `nexus_toolkit/`, or `tests/` in the targeted Ruff, Black, and MyPy steps. The full test job still collects and executes the repository test suite.

The workflow now queues runs rather than cancelling in-flight validation on the same ref. This prevents rapid commits from silently aborting tests, PostgreSQL integration, security scans, and package builds.

The broader validation workflow includes:
- Python 3.11 and 3.12 unit suites;
- ShiatoAli PostgreSQL integration tests;
- SentinelOS API bridge tests;
- Bandit high-severity threshold and pip-audit;
- wheel/source distribution build and twine validation;
- Docker Compose, Nginx, and container build checks.

A workflow being queued or started is not a pass. Release decisions require a completed successful run for the exact commit being released.
