"""Shared test fixtures: in-memory stand-ins for BrokerClient and RedisClient.

These fakes let agent tests exercise BaseAgent's message-handling lifecycle
(decode -> process -> publish -> ack/reject) without a real RabbitMQ/Redis
connection. Pattern follows the source fork's ``tests/test_dlq.py`` FakeBroker
/ FakeMessage, adapted to the ``.published`` (dict of queue -> messages) /
``.acked`` (list of payload ids) / ``.make_message()`` shape this repo's tests
expect.
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

import pytest

from plugins.registry import LoadedPlugin, load_registry


class FakeMessage:
    """Minimal stand-in for an aio-pika incoming message."""

    def __init__(self, payload: dict, headers: Optional[dict] = None) -> None:
        self.body = json.dumps(payload).encode()
        self.headers = headers or {}
        self.delivery_tag = 1


class FakeBroker:
    """Records publish/ack/reject calls in memory; mimics BrokerClient's interface."""

    def __init__(self) -> None:
        self.published: dict[str, list[dict]] = defaultdict(list)
        self.acked: list[str] = []
        self.rejected: list[bool] = []

    @staticmethod
    def make_message(payload: dict, headers: Optional[dict] = None) -> FakeMessage:
        """Build a fake incoming message carrying *payload* as its JSON body."""
        return FakeMessage(payload, headers=headers)

    @staticmethod
    def retry_queue(queue: str) -> str:
        return f"{queue}.retry"

    @staticmethod
    def dlq(queue: str) -> str:
        return f"{queue}.dlq"

    async def connect(self) -> None:
        return None

    async def ensure_dlx(self, source_queue: str, retry_ttl_ms: int) -> None:
        return None

    async def publish(
        self,
        queue: str,
        message: dict,
        priority: int = 5,
        headers: Optional[dict] = None,
        declare: bool = True,
    ) -> None:
        self.published[queue].append(message)

    async def consume(self, queue: str, handler: Callable[[Any], Awaitable[Any]]) -> None:
        return None

    async def acknowledge(self, message: Any) -> None:
        payload = json.loads(message.body.decode())
        self.acked.append(payload.get("id", "unknown"))

    async def reject(self, message: Any, requeue: bool = False) -> None:
        self.rejected.append(requeue)

    async def close(self) -> None:
        return None


class FakeCache:
    """In-memory stand-in for RedisClient.

    ``set_json``/``get_json``/``incr`` mirror ``core.cache.RedisClient``'s
    own public API/semantics (JSON de/serialization on top of get/set; an
    atomic-enough-for-tests counter) so agents ported with those calls
    (``agents/triage_agent.py``, ``agents/narrator_agent.py``) can be
    exercised against this fake without a real Redis connection.
    """

    def __init__(self) -> None:
        self.store: dict[str, str] = {}
        self.counters: dict[str, int] = {}

    async def connect(self) -> None:
        return None

    async def get(self, key: str) -> Optional[str]:
        return self.store.get(key)

    async def set(self, key: str, value: str, ttl: int = 3600) -> None:
        self.store[key] = value

    async def get_json(self, key: str) -> Optional[dict]:
        raw = self.store.get(key)
        return json.loads(raw) if raw is not None else None

    async def set_json(self, key: str, value: dict, ttl: int = 3600) -> None:
        self.store[key] = json.dumps(value, default=str)

    async def incr(self, key: str, ttl: int = 86_400) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    async def close(self) -> None:
        return None


@pytest.fixture
def fake_broker() -> FakeBroker:
    return FakeBroker()


@pytest.fixture
def fake_cache() -> FakeCache:
    return FakeCache()


@pytest.fixture
def fake_registry_with_wazuh_and_ad() -> dict[str, LoadedPlugin]:
    """The real plugin registry loaded from this repo's ``plugins/`` tree.

    Not actually "fake" -- it runs Task 2's real ``load_registry()`` against
    Task 3/4's real ``wazuh``/``ad`` plugins, which is the most faithful way
    to exercise EnrichmentAgent/ExecutorAgent against the registry shape
    they'll see in production. Named to match the brief's own fixture name.
    """
    plugins_dir = Path(__file__).resolve().parent.parent / "plugins"
    return load_registry(plugins_dir)
