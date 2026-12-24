"""Regression tests for fail-closed AES-256-GCM session storage."""

from __future__ import annotations

import os
import stat
import sys
from types import SimpleNamespace

import pytest

from shadow313.core.crypto_store import EncryptedSessionStore, KeyManager
from shadow313.core.session import Session


@pytest.fixture(autouse=True)
def isolate_key_manager(monkeypatch, request):
    if request.node.name.startswith("test_keychain_"):
        return
    monkeypatch.setattr(KeyManager, "_from_keychain", lambda self: None)

    def store_to_test_file(self, key):
        self._key_file.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._key_file.write_bytes(key)
        if os.name == "posix":
            self._key_file.chmod(0o600)

    monkeypatch.setattr(KeyManager, "_store_key", store_to_test_file)


def test_encrypted_store_round_trip_and_private_file_permissions(tmp_path):
    store = EncryptedSessionStore(tmp_path / "sessions", key_file=tmp_path / "session.key")
    store.write_encrypted("secret.json", '{"token":"sensitive-value"}')
    path = tmp_path / "sessions" / "secret.json"
    assert path.read_bytes() != b'{"token":"sensitive-value"}'
    assert store.read_encrypted("secret.json") == '{"token":"sensitive-value"}'
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE((tmp_path / "sessions").stat().st_mode) == 0o700
        assert stat.S_IMODE((tmp_path / "session.key").stat().st_mode) == 0o600


def test_encrypted_store_rejects_plaintext_instead_of_falling_back(tmp_path):
    store = EncryptedSessionStore(tmp_path / "sessions", key_file=tmp_path / "session.key")
    (tmp_path / "sessions" / "legacy.txt").write_text("plaintext-secret", encoding="utf-8")
    with pytest.raises(ValueError, match="failed authentication or decryption"):
        store.read_encrypted("legacy.txt")


def test_encrypted_store_rejects_tampered_ciphertext(tmp_path):
    store = EncryptedSessionStore(tmp_path / "sessions", key_file=tmp_path / "session.key")
    store.write_encrypted("secret.txt", "do-not-disclose")
    path = tmp_path / "sessions" / "secret.txt"
    ciphertext = bytearray(path.read_bytes())
    ciphertext[-1] ^= 0x01
    path.write_bytes(ciphertext)
    with pytest.raises(ValueError, match="failed authentication or decryption"):
        store.read_encrypted("secret.txt")


@pytest.mark.parametrize("filename", ["../outside.txt", "nested/outside.txt", "/tmp/outside.txt", "..\\\\outside.txt", ".", "..", ""])
def test_encrypted_store_rejects_path_traversal_and_non_component_names(tmp_path, filename):
    store = EncryptedSessionStore(tmp_path / "sessions", key_file=tmp_path / "session.key")
    with pytest.raises(ValueError, match="filename"):
        store.write_encrypted(filename, "secret")
    with pytest.raises(ValueError, match="filename"):
        store.read_encrypted(filename)
    assert not (tmp_path / "outside.txt").exists()


def test_invalid_existing_key_file_fails_closed(tmp_path):
    key_file = tmp_path / "session.key"
    key_file.write_bytes(b"short")
    with pytest.raises(RuntimeError, match="invalid length"):
        EncryptedSessionStore(tmp_path / "sessions", key_file=key_file)


def test_passphrase_key_derivation_uses_argon2id(tmp_path):
    manager = KeyManager(tmp_path / "session.key")
    key = manager._from_passphrase("test-only-passphrase")
    assert len(key) == 32
    salt_path = tmp_path / "session.salt"
    assert len(salt_path.read_bytes()) == 32
    if os.name == "posix":
        assert stat.S_IMODE(salt_path.stat().st_mode) == 0o600


def test_passphrase_key_derivation_rejects_invalid_salt(tmp_path):
    (tmp_path / "session.salt").write_bytes(b"bad-salt")
    manager = KeyManager(tmp_path / "session.key")
    with pytest.raises(RuntimeError, match="salt is invalid"):
        manager._from_passphrase("test-only-passphrase")


def test_list_sessions_includes_encrypted_metadata_without_decrypting(tmp_path):
    sessions_dir = tmp_path / "sessions"
    key_file = tmp_path / "session.key"
    encrypted = Session(sessions_dir=str(sessions_dir), encrypt=True, key_file=key_file)
    encrypted.set_target("private-target")
    Session(sessions_dir=str(sessions_dir))
    listed = Session.list_sessions(str(sessions_dir))
    by_id = {item["session_id"]: item for item in listed}
    assert encrypted.id in by_id
    assert by_id[encrypted.id]["encrypted"] is True
    assert by_id[encrypted.id]["metadata_status"] == "encrypted_or_unreadable"
    assert by_id[encrypted.id]["target"] == ""
    assert len(listed) == 2


def test_keychain_unavailable_uses_protected_file_fallback(tmp_path, monkeypatch):
    class KeyringError(Exception):
        pass

    def unavailable(*args):
        raise KeyringError("backend unavailable")

    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=KeyringError),
        get_password=unavailable,
        set_password=unavailable,
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    manager = KeyManager(tmp_path / "session.key")

    assert manager._from_keychain() is None
    manager._store_key(b"k" * 32)
    assert (tmp_path / "session.key").read_bytes() == b"k" * 32


def test_keychain_corrupt_key_is_not_silently_replaced(tmp_path, monkeypatch):
    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=type("KeyringError", (Exception,), {})),
        get_password=lambda *args: "not-hex",
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    manager = KeyManager(tmp_path / "session.key")

    with pytest.raises(RuntimeError, match="keychain session key is malformed"):
        manager._from_keychain()


def test_keychain_unexpected_programming_error_is_not_swallowed(tmp_path, monkeypatch):
    class KeyringError(Exception):
        pass

    def broken(*args):
        raise RuntimeError("unexpected backend programming error")

    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=KeyringError),
        get_password=broken,
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    manager = KeyManager(tmp_path / "session.key")

    with pytest.raises(RuntimeError, match="unexpected backend programming error"):
        manager._from_keychain()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics required")
def test_keychain_key_file_reader_rejects_symlink(tmp_path):
    target = tmp_path / "target"
    target.write_bytes(b"k" * 32)
    key_file = tmp_path / "session.key"
    key_file.symlink_to(target)
    manager = KeyManager(key_file)

    with pytest.raises(RuntimeError, match="must not be a symlink"):
        manager._from_key_file()


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics required")
def test_keychain_key_file_writer_rejects_symlink(tmp_path, monkeypatch):
    target = tmp_path / "target"
    target.write_bytes(b"original-target-content")
    key_file = tmp_path / "session.key"
    key_file.symlink_to(target)
    class KeyringError(Exception):
        pass

    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=KeyringError),
        set_password=lambda *args: (_ for _ in ()).throw(KeyringError("unavailable")),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    manager = KeyManager(key_file)

    with pytest.raises(RuntimeError, match="must not be a symlink"):
        manager._store_key(b"k" * 32)
    assert target.read_bytes() == b"original-target-content"


def test_keychain_key_file_write_is_atomic_and_private(tmp_path, monkeypatch):
    class KeyringError(Exception):
        pass

    fake_keyring = SimpleNamespace(
        errors=SimpleNamespace(KeyringError=KeyringError),
        set_password=lambda *args: (_ for _ in ()).throw(KeyringError("unavailable")),
    )
    monkeypatch.setitem(sys.modules, "keyring", fake_keyring)
    manager = KeyManager(tmp_path / "session.key")
    manager._store_key(b"k" * 32)
    assert manager._key_file.read_bytes() == b"k" * 32
    if os.name == "posix":
        assert stat.S_IMODE(manager._key_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(manager._key_file.parent.stat().st_mode) == 0o700
