"""Durable quantum job state-machine tests."""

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
