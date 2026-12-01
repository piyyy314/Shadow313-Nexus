"""
Root conftest.py — ensures all local packages are importable in CI.
Adds workspace root to sys.path so shadow313_platform, nexus_toolkit, etc.
are always discoverable without needing a separate pip install.
"""

import os
import sys

# Add workspace root to path (handles CI environments where local packages
# like shadow313_platform and nexus_toolkit aren't installed as editable packages)
ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def pytest_sessionstart(session):
    """Prevent developer shell secrets and model overrides leaking into tests."""
    for name in (
        "SHADOW313_API_KEY",
        "SHADOW313_AI_MODEL",
        "SHADOW313_ENV",
    ):
        os.environ.pop(name, None)
