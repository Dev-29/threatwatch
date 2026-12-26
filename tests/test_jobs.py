"""Tests for the background job runner's cancellation support."""

import asyncio

from sqlalchemy import select

from threatwatch.core import jobs
from threatwatch.db import session_scope
from threatwatch.models import JobRun


def test_cancel_returns_false_when_nothing_running():
    assert jobs.cancel("nope", "x") is False


def test_running_job_is_cancelled_and_recorded(db):
    async def go():
        started = asyncio.Event()

        async def slow(job_id):
            started.set()
            await asyncio.sleep(30)
            return {"message": "should not finish"}

        assert jobs.submit("test_cancel", slow, target="t1") is True
        await started.wait()
        assert jobs.is_running("test_cancel", "t1") is True
        assert jobs.cancel("test_cancel", "t1") is True
        await jobs._running[("test_cancel", "t1")]  # let run_job finalize

    asyncio.run(go())

    with session_scope() as s:
        row = s.scalar(select(JobRun).where(JobRun.kind == "test_cancel").order_by(JobRun.id.desc()))
        assert row is not None
        assert row.status == "cancelled"
        assert row.finished_at is not None


def test_duplicate_job_is_rejected(db):
    import contextlib

    async def go():
        started = asyncio.Event()

        async def slow(job_id):
            started.set()
            await asyncio.sleep(30)
            return {}

        assert jobs.submit("test_dup", slow, target="t2") is True
        await started.wait()
        # a second identical job must not start while the first runs
        assert jobs.submit("test_dup", slow, target="t2") is False
        jobs.cancel("test_dup", "t2")
        with contextlib.suppress(asyncio.CancelledError):
            await jobs._running[("test_dup", "t2")]

    asyncio.run(go())
