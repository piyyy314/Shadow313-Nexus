"""API authentication and request-bound tests."""

import pytest

fastapi = pytest.importorskip("fastapi")
from fastapi.testclient import TestClient

from shadow313.quantum_platform.api import create_app


class StubService:
    def execute(self, goal, *, backend="aer", shots=1024):
        return {"goal": goal, "backend": backend, "shots": shots}


def test_api_requires_long_key_and_authenticates_requests():
    with pytest.raises(ValueError, match="at least 32"):
        create_app(StubService(), api_key="short")

    client = TestClient(create_app(StubService(), api_key="a" * 40))
    assert client.get("/health").status_code == 200
    assert client.post("/execute", json={"goal": "bell"}).status_code == 401
    response = client.post(
        "/execute",
        json={"goal": "bell", "shots": 512},
        headers={"X-API-Key": "a" * 40},
    )
    assert response.status_code == 200
    assert response.json()["shots"] == 512
