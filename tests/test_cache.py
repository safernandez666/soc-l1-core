"""Tests for ``core/cache.py``'s failure behaviour (finding I5).

``set``/``set_json`` used to log a write failure and return normally, and
``incr`` used to return ``0`` on failure. Both turned a Redis outage into
silent data loss -- a swallowed write let ``BaseAgent._handle`` ack the
message as processed, and a ``0`` counter made ``TriageAgent`` mint the same
incident id over and over. Both now raise, which is what engages
``BaseAgent``'s existing retry-then-DLQ handling.
"""

from __future__ import annotations

import pytest

from core.base_agent import BaseAgent
from core.cache import RedisClient


class _BrokenRedis:
    """Stand-in for ``redis.asyncio.Redis`` where every command fails."""

    def __init__(self, error: Exception | None = None) -> None:
        self.error = error or ConnectionError("redis is down")

    async def setex(self, *args, **kwargs):
        raise self.error

    async def get(self, *args, **kwargs):
        raise self.error

    async def incr(self, *args, **kwargs):
        raise self.error

    async def expire(self, *args, **kwargs):
        raise self.error


def _broken_client() -> RedisClient:
    client = RedisClient("redis://unused")
    client.client = _BrokenRedis()
    return client


@pytest.mark.asyncio
async def test_set_raises_instead_of_silently_losing_the_write():
    with pytest.raises(ConnectionError):
        await _broken_client().set("k", "v", ttl=60)


@pytest.mark.asyncio
async def test_set_json_raises_instead_of_silently_losing_the_write():
    with pytest.raises(ConnectionError):
        await _broken_client().set_json("incident:INC-1", {"id": "INC-1"}, ttl=60)


@pytest.mark.asyncio
async def test_incr_raises_instead_of_returning_zero():
    """Returning 0 made every incident created during an outage share the
    id ``INC-YYYYMMDD-0000`` and overwrite the previous one's record."""
    with pytest.raises(ConnectionError):
        await _broken_client().incr("incident_seq:20261104")


@pytest.mark.asyncio
async def test_set_without_connect_still_raises_runtime_error():
    with pytest.raises(RuntimeError, match="not connected"):
        await RedisClient("redis://unused").set("k", "v")


# ---------------------------------------------------------------------------
# The reason raising is the right call: BaseAgent already handles it.
# ---------------------------------------------------------------------------


class _WritingAgent(BaseAgent):
    name = "writer"
    input_queue = "test.in"
    output_queue = None

    async def process(self, payload: dict) -> dict:
        await self.cache.set_json(f"incident:{payload['id']}", payload, ttl=60)
        return payload


@pytest.mark.asyncio
async def test_a_failed_write_is_retried_rather_than_acked_as_done(fake_broker):
    """A raised write failure must reach ``BaseAgent._handle_failure``, which
    schedules a retry -- not be swallowed into a success that acks the
    message and drops the incident.
    """
    agent = _WritingAgent(broker=fake_broker, cache=_broken_client())
    await agent._handle(fake_broker.make_message({"id": "INC-1"}))

    assert fake_broker.published["test.in.retry"], "the message should have been retried"
    assert fake_broker.published["test.in.retry"][0] == {"id": "INC-1"}


@pytest.mark.asyncio
async def test_a_failed_write_is_dead_lettered_after_the_retry_budget(fake_broker):
    agent = _WritingAgent(broker=fake_broker, cache=_broken_client())
    await agent._handle(
        fake_broker.make_message({"id": "INC-1"}, headers={"x-retry-count": 3})
    )

    assert fake_broker.published["test.in.dlq"], "the message should have been dead-lettered"
