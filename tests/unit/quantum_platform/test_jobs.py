"""Durable quantum job state-machine tests."""

import os

import pytest

from shadow313.quantum_platform.jobs import JobStateError, JobStore


def test_job_state_machine_persists_results(tmp_path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    job = store.create("prepare Bell pair", "aer", 512)

    assert job["state"] == "queued"
    store.set_task_id(job["job_id"], "celery-task-1")
    store.transition(job["job_id"], "running")
    completed = store.transition(
        job["job_id"],
        "completed",
        result={"counts": {"00": 256, "11": 256}},
    )

    assert completed["state"] == "completed"
    assert completed["task_id"] == "celery-task-1"
    assert completed["result"]["counts"]["00"] == 256
    with pytest.raises(JobStateError, match="Invalid quantum job transition"):
        store.transition(job["job_id"], "running")


def test_failed_job_cannot_be_marked_completed(tmp_path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    job = store.create("prepare Bell pair", "aer", 10)
    store.transition(job["job_id"], "failed", error="backend unavailable")
    with pytest.raises(JobStateError):
        store.transition(job["job_id"], "completed", result={})


def test_job_input_is_bounded(tmp_path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    with pytest.raises(ValueError, match="shots"):
        store.create("prepare Bell pair", "aer", 100001)



def test_job_history_is_bounded_and_newest_first(tmp_path):
    store = JobStore(tmp_path / "jobs.sqlite3")
    first = store.create("first goal", "aer", 10)
    second = store.create("second goal", "aer", 10)

    history = store.list_jobs(limit=2)
    assert [job["job_id"] for job in history] == [second["job_id"], first["job_id"]]
    with pytest.raises(ValueError, match="between 1 and 500"):
        store.list_jobs(limit=0)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file permission semantics required")
def test_job_store_database_is_private(tmp_path):
    import stat

    database = tmp_path / "jobs.sqlite3"
    store = JobStore(database)
    assert stat.S_IMODE(database.stat().st_mode) == 0o600
    store.create("private job", "aer", 10)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink semantics required")
def test_job_store_rejects_symlink_database(tmp_path):
    database = tmp_path / "real.sqlite3"
    database.write_bytes(b"not a database")
    linked = tmp_path / "jobs.sqlite3"
    linked.symlink_to(database)

    with pytest.raises(ValueError, match="must not be a symlink"):
        JobStore(linked)
    assert database.read_bytes() == b"not a database"


@pytest.mark.skipif(os.name != "posix", reason="POSIX hard-link semantics required")
def test_job_store_rejects_hard_linked_database(tmp_path):
    database = tmp_path / "jobs.sqlite3"
    database.write_bytes(b"not a database")
    os.link(database, tmp_path / "second-link.sqlite3")

    with pytest.raises(ValueError, match="multiple hard links"):
        JobStore(database)


@pytest.mark.skipif(os.name != "posix", reason="POSIX directory permission semantics required")
def test_job_store_tightens_owned_database_directory(tmp_path):
    import stat

    private_dir = tmp_path / "quantum"
    private_dir.mkdir(mode=0o755)
    private_dir.chmod(0o755)
    database = private_dir / "jobs.sqlite3"

    JobStore(database)

    assert stat.S_IMODE(private_dir.stat().st_mode) == 0o700
