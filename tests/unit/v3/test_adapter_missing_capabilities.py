"""Regression tests for optional V3 bridge modules absent from this checkout."""

from __future__ import annotations

import sys

import pytest

from shadow313.v3.bridge.v3_adapter import (
    ModelRegistry,
    v3_attest,
    v3_incident_response,
)


class _Output:
    def info(self, *_args, **_kwargs):
        pass

    def warning(self, *_args, **_kwargs):
        pass


class _Session:
    session_id = "test-v3-bridge-session"

    def write(self, *_args, **_kwargs):
        pass


class _Context:
    output = _Output()
    session = _Session()


@pytest.fixture(autouse=True)
def reset_model_registry(monkeypatch):
    ModelRegistry._instance = None
    for module_name in (
        "shadow313.v3.lstm_detector",
        "shadow313.v3.incident_response",
        "shadow313.v3.ztas.tpm_sealed_attestation",
    ):
        monkeypatch.setitem(sys.modules, module_name, None)
    yield
    ModelRegistry._instance = None


def test_missing_lstm_detector_is_explicitly_unavailable():
    with pytest.raises(RuntimeError, match="V3 LSTM detector is unavailable"):
        ModelRegistry().get_detector()


def test_missing_incident_response_engine_is_explicitly_unavailable():
    with pytest.raises(RuntimeError, match="V3 incident response is unavailable"):
        ModelRegistry().get_ir_engine()


@pytest.mark.asyncio
async def test_incident_response_command_reports_unavailable():
    result = await v3_incident_response(_Context())

    assert result["success"] is False
    assert result["available"] is False
    assert result["component"] == "v3_incident_response"


@pytest.mark.asyncio
async def test_tpm_attestation_command_reports_unavailable():
    result = await v3_attest(_Context())

    assert result["success"] is False
    assert result["available"] is False
    assert result["component"] == "v3_tpm_attestation"
