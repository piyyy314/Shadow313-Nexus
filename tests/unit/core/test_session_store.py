from __future__ import annotations

import json

from shadow313.core.session_store import SessionStore


def test_session_store_creates_and_reloads_session(tmp_path):
    store = SessionStore(tmp_path)
    session_id = store.create(operator="unit-test", tags=["regression"])

    reloaded = SessionStore(tmp_path)

    assert reloaded.get(session_id)["operator"] == "unit-test"
    assert reloaded.get(session_id)["tags"] == ["regression"]
    assert reloaded.load_errors == []


def test_corrupt_session_record_is_reported_not_silently_ignored(tmp_path):
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{invalid", encoding="utf-8")

    store = SessionStore(tmp_path)

    assert store.load_errors == [
        {"path": str(corrupt), "error": "JSONDecodeError"}
    ]


def test_session_records_are_plain_json_and_directory_is_private_on_posix(tmp_path):
    store = SessionStore(tmp_path)
    session_id = store.create()

    record = json.loads((tmp_path / f"{session_id}.json").read_text(encoding="utf-8"))
    assert record["id"] == session_id

    import os
    import stat

    if os.name == "posix":
        assert stat.S_IMODE(tmp_path.stat().st_mode) == 0o700
        assert stat.S_IMODE((tmp_path / f"{session_id}.json").stat().st_mode) == 0o600
