"""ML-DSA-65 and 313 Temporal Binding regression tests."""

import json

import pytest

try:
    from keyring.backends import SecretService as _secret_service_backend
except ImportError:
    _secret_service_backend = None

from shadow313.quantum_platform.binding import MLDSA65Signer, TemporalBinder


def _approved_test_keyring_backend():
    if _secret_service_backend is None:
        pytest.skip("keyring SecretService backend is unavailable")
    return object.__new__(_secret_service_backend.Keyring)


def test_binding_round_trip_and_tamper_rejection():
    pytest.importorskip("pqcrypto")
    binder = TemporalBinder(signer=MLDSA65Signer(), max_wait_seconds=10)
    record = binder.create({"algorithm": "bell_state", "counts": {"00": 50, "11": 50}})
    payload = record.to_dict()

    assert payload["timestamp_ns"] % 1000 == 313
    assert payload["signature_algorithm"] == "ML-DSA-65"
    assert TemporalBinder.verify(payload) is True

    payload["payload"]["counts"]["00"] = 49
    assert TemporalBinder.verify(payload) is False


def test_timestamp_convention_does_not_busy_wait_on_100ns_clock(monkeypatch):
    # Windows FILETIME-backed clocks expose 100 ns increments. The prior
    # modulo polling could never observe a value ending in 313.
    from shadow313.quantum_platform import binding as binding_module

    samples = iter((1_700_000_000_000_000_000, 1_700_000_000_000_000_100))
    monkeypatch.setattr(binding_module.time, "time_ns", lambda: next(samples))
    binder = TemporalBinder.__new__(TemporalBinder)

    timestamp = binder._timestamp()

    assert timestamp == 1_700_000_000_000_000_313
    assert timestamp % 1_000 == 313


def test_timestamp_convention_is_deterministic_and_uses_wall_clock(monkeypatch):
    from shadow313.quantum_platform import binding as binding_module

    monkeypatch.setattr(binding_module.time, "time_ns", lambda: 1_700_000_000_000_000_999)
    binder = TemporalBinder.__new__(TemporalBinder)

    assert binder._timestamp() == 1_700_000_000_000_000_313


def _child_holds_key_file_lock(lock_path, entered, release):
    from pathlib import Path

    from shadow313.quantum_platform.binding import _exclusive_key_file_lock

    with _exclusive_key_file_lock(Path(lock_path)):
        entered.set()
        if not release.wait(10):
            raise TimeoutError("Parent did not release the process-lock test.")


def test_key_file_lock_serializes_processes(tmp_path):
    import multiprocessing
    import threading

    from shadow313.quantum_platform.binding import _exclusive_key_file_lock

    context = multiprocessing.get_context("spawn")
    child_entered = context.Event()
    release_child = context.Event()
    lock_path = tmp_path / "signer.lock"
    child = context.Process(
        target=_child_holds_key_file_lock,
        args=(str(lock_path), child_entered, release_child),
    )
    parent_attempted = threading.Event()
    parent_acquired = threading.Event()

    def parent_worker():
        parent_attempted.set()
        with _exclusive_key_file_lock(lock_path):
            parent_acquired.set()

    parent = threading.Thread(target=parent_worker, daemon=True)
    child.start()
    try:
        assert child_entered.wait(10)
        parent.start()
        assert parent_attempted.wait(5)
        assert not parent_acquired.wait(0.2)
    finally:
        release_child.set()
        child.join(10)
        if parent.ident is not None:
            parent.join(10)

    assert child.exitcode == 0
    assert not parent.is_alive()
    assert parent_acquired.is_set()


def test_mldsa_signature_is_not_hmac():
    pytest.importorskip("pqcrypto")
    signer = MLDSA65Signer()
    message = b"shadow313 quantum binding test"
    signature = signer.sign(message)

    assert signer.algorithm == "ML-DSA-65"
    assert signer.verify(message, signature)
    assert not signer.verify(message + b"!", signature)



def test_binding_can_require_a_trusted_public_key():
    pytest.importorskip("pqcrypto")
    binder = TemporalBinder(signer=MLDSA65Signer(), max_wait_seconds=10)
    payload = binder.create({"purpose": "trusted-key-check"}).to_dict()
    assert TemporalBinder.verify(payload, trusted_public_key=binder.signer.public_key)
    assert not TemporalBinder.verify(payload, trusted_public_key=b"untrusted-key")



def test_load_or_create_uses_keychain_wrapped_encrypted_file(tmp_path, monkeypatch):
    import sys
    from types import SimpleNamespace

    pytest.importorskip("pqcrypto")
    secrets_store = {}

    def get_password(service, username):
        return secrets_store.get((service, username))

    def set_password(service, username, value):
        secrets_store[(service, username)] = value

    fake_keyring = SimpleNamespace(
        get_password=get_password,
        set_password=set_password,
        get_keyring=_approved_test_keyring_backend,
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    key_path = tmp_path / "ml-dsa-65.json"
    first = MLDSA65Signer.load_or_create(key_path=key_path)
    stored_file = key_path.read_text(encoding="utf-8")

    assert first.secret_key.hex() not in stored_file
    assert "ciphertext" in stored_file
    assert json.loads(stored_file)["version"] == 2
    second = MLDSA65Signer.load_or_create(key_path=key_path)

    assert second.public_key == first.public_key
    assert second.secret_key == first.secret_key

    import base64
    tampered = json.loads(stored_file)
    tampered["public_key"] = base64.b64encode(b"x" * len(first.public_key)).decode("ascii")
    key_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(RuntimeError, match="storage failed"):
        MLDSA65Signer.load_or_create(key_path=key_path)


def test_key_file_algorithm_metadata_tampering_is_rejected(tmp_path, monkeypatch):
    import json
    import sys
    from types import SimpleNamespace

    pytest.importorskip("pqcrypto")
    secrets_store = {}

    def get_password(service, username):
        return secrets_store.get((service, username))

    def set_password(service, username, value):
        secrets_store[(service, username)] = value

    monkeypatch.setitem(
        sys.modules,
        "keyring",
        SimpleNamespace(
            get_password=get_password,
            set_password=set_password,
            get_keyring=_approved_test_keyring_backend,
        ),
    )
    key_path = tmp_path / "ml-dsa-65.json"
    MLDSA65Signer.load_or_create(key_path=key_path)
    stored = json.loads(key_path.read_text(encoding="utf-8"))
    stored["algorithm"] = "HMAC"
    key_path.write_text(json.dumps(stored), encoding="utf-8")

    with pytest.raises(RuntimeError, match="key storage failed"):
        MLDSA65Signer.load_or_create(key_path=key_path)


def test_missing_encrypted_key_file_does_not_rotate_existing_identity(
    tmp_path, monkeypatch
):
    import base64
    import secrets
    import sys
    from types import SimpleNamespace

    pytest.importorskip("pqcrypto")
    secrets_store = {
        ("shadow313-quantum", "ml-dsa-65-wrapping-key"): base64.b64encode(
            secrets.token_bytes(32)
        ).decode("ascii")
    }
    fake_keyring = SimpleNamespace(
        get_password=lambda service, username: secrets_store.get((service, username)),
        set_password=lambda service, username, value: secrets_store.__setitem__(
            (service, username), value
        ),
        get_keyring=_approved_test_keyring_backend,
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    with pytest.raises(RuntimeError, match="storage failed"):
        MLDSA65Signer.load_or_create(key_path=tmp_path / "missing" / "ml-dsa-65.json")


def test_spoofed_approved_keyring_module_name_is_rejected():
    from types import SimpleNamespace

    class SpoofedBackend:
        pass

    SpoofedBackend.__module__ = "keyring.backends.SecretService"
    fake_keyring = SimpleNamespace(get_keyring=lambda: SpoofedBackend())

    with pytest.raises(RuntimeError, match="class identity"):
        MLDSA65Signer._require_os_keyring_backend(fake_keyring)


def test_plaintext_keyring_backend_is_rejected(tmp_path, monkeypatch):
    import sys
    monkeypatch.setenv("SHADOW313_ENV", "production")
    monkeypatch.delenv("SHADOW313_ALLOW_INSECURE_TEST_KEYRING", raising=False)
    from types import SimpleNamespace

    pytest.importorskip("pqcrypto")

    class PlaintextBackend:
        pass

    PlaintextBackend.__module__ = "keyrings.alt.file"
    fake_keyring = SimpleNamespace(
        get_password=lambda *_args: None,
        set_password=lambda *_args: None,
        get_keyring=lambda: PlaintextBackend(),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)

    with pytest.raises(RuntimeError, match="OS keychain or encrypted ML-DSA key storage failed"):
        MLDSA65Signer.load_or_create(key_path=tmp_path / "ml-dsa-65.json")


def test_plaintext_keyring_backend_cannot_be_enabled_by_test_env(monkeypatch):
    from types import SimpleNamespace

    from shadow313.quantum_platform.binding import MLDSA65Signer

    class PlaintextBackend:
        pass

    PlaintextBackend.__module__ = "keyrings.alt.file"
    backend_module = SimpleNamespace(get_keyring=lambda: PlaintextBackend())
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("SHADOW313_ENV", "test")
    monkeypatch.setenv("SHADOW313_ALLOW_INSECURE_TEST_KEYRING", "true")

    with pytest.raises(RuntimeError, match="Insecure or unrecognized keyring backend"):
        MLDSA65Signer._require_os_keyring_backend(backend_module)
