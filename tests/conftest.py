"""Shared test fixtures: in-memory stand-ins for BrokerClient and RedisClient.

These fakes let agent tests exercise BaseAgent's message-handling lifecycle
(decode -> process -> publish -> ack/reject) without a real RabbitMQ/Redis
connection. Pattern follows the source fork's ``tests/test_dlq.py`` FakeBroker
/ FakeMessage, adapted to the ``.published`` (dict of queue -> messages) /
``.acked`` (list of payload ids) / ``.make_message()`` shape this repo's tests
expect.
"""

from __future__ import annotations

import base64
import json
from collections import defaultdict
from collections.abc import Awaitable, Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from plugins.registry import LoadedPlugin, load_registry
from plugins.schema import PluginManifest

# ---------------------------------------------------------------------------
# Authentication for the test app
# ---------------------------------------------------------------------------
# ``api/main.py``'s ``require_authentication`` middleware gates every route
# but a tiny allowlist, and ``core/auth.py`` is fail-closed: an app built with
# no auth config denies EVERY request with a 503. So the test app configures
# the simplest mode that makes ``AuthManager.is_enabled`` true (basic, with
# throwaway credentials) and the test client sends those credentials by
# default -- the suite then exercises the real gate instead of bypassing it.
#
# A test that needs to see the gate from the outside builds its own client:
# see ``unauthenticated_test_client`` below.
TEST_AUTH_USERNAME = "test-operator"
TEST_AUTH_PASSWORD = "test-password"

TEST_AUTH_CONFIG = {
    "auth_mode": "basic",
    "ui_auth_username": TEST_AUTH_USERNAME,
    "ui_auth_password": TEST_AUTH_PASSWORD,
    "session_secret": "test-session-signing-key",
}

TEST_AUTH_HEADERS = {
    "Authorization": "Basic "
    + base64.b64encode(f"{TEST_AUTH_USERNAME}:{TEST_AUTH_PASSWORD}".encode()).decode()
}


class FakeMessage:
    """Minimal stand-in for an aio-pika incoming message."""

    def __init__(self, payload: dict, headers: dict | None = None) -> None:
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
    def make_message(payload: dict, headers: dict | None = None) -> FakeMessage:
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
        headers: dict | None = None,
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


class _FakeRedisConn:
    """Minimal stand-in for the real ``redis.asyncio.Redis`` object that
    ``core.cache.RedisClient.client`` holds once connected.

    ``api/dashboard.py``'s ``GET /dashboard/kpis`` scans incidents via
    ``RedisClient.client.keys("incident:*")`` -- the same idiom
    ``tests/integration/test_lab_e2e.py``'s ``poll_until_incident_created``
    uses against a real connection. ``FakeCache`` otherwise only mirrors
    ``RedisClient``'s own get/set/incr surface, not the raw ``.client``
    attribute, so this exposes just enough of it (``.keys()``, pattern
    matching via ``fnmatch`` the way Redis' own ``KEYS`` glob does) for that
    one call site to work against the fake.
    """

    def __init__(self, cache: FakeCache) -> None:
        self._cache = cache

    async def keys(self, pattern: str) -> list[str]:
        import fnmatch

        return [key for key in self._cache.store if fnmatch.fnmatch(key, pattern)]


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
        # Last TTL each key was written with, so a test can assert a writer
        # passed the right one (see finding I4 -- approve/reject silently
        # wrote incidents with RedisClient's 1-hour default).
        self.ttls: dict[str, int] = {}
        # See _FakeRedisConn's docstring -- only ``.keys()`` is implemented,
        # so ``app/main.py``'s health_check (``getattr(..., "client", None)``
        # then ``.ping()``) still reports "unhealthy" against this fake, same
        # as before this attribute existed (AttributeError is caught there).
        self.client = _FakeRedisConn(self)

    async def connect(self) -> None:
        return None

    async def get(self, key: str) -> str | None:
        return self.store.get(key)

    async def set(self, key: str, value: str, ttl: int = 3600) -> None:
        self.store[key] = value
        self.ttls[key] = ttl

    async def get_json(self, key: str) -> dict | None:
        raw = self.store.get(key)
        return json.loads(raw) if raw is not None else None

    async def set_json(self, key: str, value: dict, ttl: int = 3600) -> None:
        self.store[key] = json.dumps(value, default=str)
        self.ttls[key] = ttl

    # Batch read surface mirroring RedisClient.scan_keys/mget_json (the
    # SCAN + MGET pair api/incidents_store.py and api/alerts_store.py use).
    # Same best-effort contract: a missing or garbled value is skipped.
    async def scan_keys(self, pattern: str) -> list[str]:
        return await self.client.keys(pattern)

    async def mget_json(self, keys: list[str]) -> list[dict]:
        values = []
        for key in keys:
            raw = self.store.get(key)
            if raw is None:
                continue
            try:
                values.append(json.loads(raw))
            except json.JSONDecodeError:
                continue
        return values

    async def incr(self, key: str, ttl: int = 86_400) -> int:
        self.counters[key] = self.counters.get(key, 0) + 1
        return self.counters[key]

    async def delete(self, key: str) -> None:
        self.store.pop(key, None)
        self.ttls.pop(key, None)

    async def close(self) -> None:
        return None


class FakeConfigService:
    """In-memory stand-in for ``core.config_service.ConfigService``.

    Mirrors the real service's ``get``/``get_all``/``set``/``delete`` surface
    (used by ``api/main.py``'s generic ``/config`` routes and by
    ``api/marketplace.py``/``api/mitre.py`` for per-plugin enabled-state and
    config-override persistence) without needing a real Postgres connection.
    """

    def __init__(self) -> None:
        self.store: dict[str, dict] = {}

    async def connect(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def get(self, key: str, default: dict | None = None) -> dict | None:
        return self.store.get(key, default)

    async def get_all(self) -> dict[str, dict]:
        return dict(self.store)

    async def set(self, key: str, value: dict, updated_by: str = "system") -> None:
        self.store[key] = value

    async def delete(self, key: str) -> None:
        self.store.pop(key, None)


@pytest.fixture
def auth_config_basic() -> dict:
    """``create_app(auth_config=...)`` for a test that builds its own app.

    Same config ``api_app`` uses -- the minimum that makes
    ``AuthManager.is_enabled`` true, so the app answers instead of 503ing.
    """
    return dict(TEST_AUTH_CONFIG)


@pytest.fixture
def auth_headers() -> dict:
    """The test operator's Basic credentials, for a hand-built TestClient."""
    return dict(TEST_AUTH_HEADERS)


@pytest.fixture
def fake_broker() -> FakeBroker:
    return FakeBroker()


@pytest.fixture
def fake_cache() -> FakeCache:
    return FakeCache()


@pytest.fixture
def fake_config_service() -> FakeConfigService:
    return FakeConfigService()


class FakeAuditPool:
    """Stand-in for the asyncpg pool ``api/dashboard.py``'s ``audit_events``
    -backed routes (``/dashboard/timeseries``, ``/dashboard/recent-activity``)
    query, via that module's ``_get_audit_pool``.

    Deliberately dumb: ``.fetch()`` ignores the SQL text/params entirely and
    returns whatever rows a test put in ``.rows``. That's intentional, not a
    shortcut -- ``api/dashboard.py`` re-applies its own ``timestamp >=
    since``/event_type filtering and day-bucketing in PYTHON over whatever
    ``.fetch()`` returns (see that module's docstring), so the real logic
    under test lives there, not in a hand-written SQL string nothing in
    this test suite runs against a real Postgres to verify anyway (no
    writer populates ``audit_events`` in this codebase yet -- see
    ``api/dashboard.py``'s "On audit_events" docstring section).

    Rows are plain dicts with ``timestamp``/``event_type``/``agent``/
    ``incident_id`` keys -- ``dict.__getitem__`` is all ``api/dashboard.py``
    needs from an asyncpg ``Record``, so a dict is a faithful enough stand-in.
    """

    def __init__(self) -> None:
        self.rows: list[dict] = []

    async def fetch(self, query: str, *args: Any) -> list[dict]:
        return list(self.rows)


@pytest.fixture
def fake_audit_pool() -> FakeAuditPool:
    return FakeAuditPool()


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


class RecordingEnricher:
    """Enricher stub that records every call and returns a canned result.

    Same duck-typed shape the real plugin enrichers expose (an async
    ``enrich(incident) -> dict``), so ``EnrichmentAgent`` cannot tell it
    apart from one loaded off disk. ``calls`` is what lets a test assert a
    DISABLED plugin was never invoked (not merely that its output was
    dropped afterwards).
    """

    def __init__(self, result: dict | None = None, raises: Exception | None = None) -> None:
        self.result = {} if result is None else result
        self.raises = raises
        self.calls: list[Any] = []
        self.configs: list[dict] = []

    def reconfigure(self, cfg: dict) -> None:
        self.configs.append(dict(cfg or {}))

    async def enrich(self, incident: Any) -> dict:
        self.calls.append(incident)
        if self.raises is not None:
            raise self.raises
        return self.result


class RecordingAction:
    """Action stub mirroring the real plugins' duck-typed ``execute``."""

    def __init__(self, result: dict | None = None, raises: Exception | None = None) -> None:
        self.result = {"status": "simulated"} if result is None else result
        self.raises = raises
        self.calls: list[tuple[Any, bool]] = []
        self.configs: list[dict] = []

    def reconfigure(self, cfg: dict) -> None:
        self.configs.append(dict(cfg or {}))

    async def execute(self, action: Any, dry_run: bool = False) -> dict:
        self.calls.append((action, dry_run))
        if self.raises is not None:
            raise self.raises
        return dict(self.result)


@pytest.fixture
def make_loaded_plugin():
    """Build a ``LoadedPlugin`` the way ``load_registry`` would, in memory.

    Lets a test assemble an arbitrary registry (including a third,
    throwaway action plugin -- the "adding a plugin needs no edits
    elsewhere" check) without writing a plugin directory to disk. The
    manifest is a REAL ``PluginManifest``, so a test cannot accidentally
    rely on a field the schema doesn't have.
    """

    def _make(
        plugin_id: str,
        *,
        types: list[str],
        action_types: list[str] | None = None,
        config_schema: dict | None = None,
        mitre_techniques: list[str] | None = None,
        enricher: Any = None,
        action: Any = None,
    ) -> LoadedPlugin:
        manifest = PluginManifest(
            id=plugin_id,
            type=types,
            label=plugin_id,
            config_schema=config_schema or {},
            mitre_techniques=mitre_techniques or [],
            action_types=action_types or [],
        )
        attrs: dict[str, Any] = {}
        if "enricher" in types:
            attrs["enricher"] = enricher if enricher is not None else RecordingEnricher()
        if "action" in types:
            attrs["action"] = action if action is not None else RecordingAction()
        return LoadedPlugin(manifest=manifest, module=SimpleNamespace(**attrs))

    return _make


@pytest.fixture
def api_app(fake_broker, fake_cache, fake_config_service, fake_audit_pool):
    """The FastAPI app (Task 6), wired to in-memory fakes + the real registry.

    Imported lazily inside the fixture body (rather than at module scope) so
    that test collection for THIS file never fails before ``api/main.py``
    exists -- only the test functions that actually use ``api_app`` (via
    ``api_test_client``) do, which is what lets Task 6's TDD "verify it
    fails" steps fail on a missing route/404 rather than on a collection
    error.

    ``app.state.audit_pool`` is attached here (not by ``create_app`` itself
    -- ``api/main.py`` is out of scope for the dashboard-redesign feature
    that added this) so ``api/dashboard.py``'s ``_get_audit_pool`` finds it
    immediately and never falls through to opening a real ``asyncpg``
    connection in tests. Harmless for every test that doesn't touch an
    audit_events-backed route -- it just sits there unused with 0 rows.
    """
    from api.main import create_app

    plugins_dir = Path(__file__).resolve().parent.parent / "plugins"
    registry = load_registry(plugins_dir)
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        postgres_dsn=None,
        api_key=None,
        auth_config=TEST_AUTH_CONFIG,
    )
    app.state.audit_pool = fake_audit_pool
    return app


@pytest.fixture
def api_test_client(api_app) -> TestClient:
    """A ``fastapi.testclient.TestClient`` around the Task 6 app, carrying the
    test operator's Basic credentials on every request (see
    ``TEST_AUTH_CONFIG``)."""
    return TestClient(api_app, headers=TEST_AUTH_HEADERS)


@pytest.fixture
def unauthenticated_test_client(api_app) -> TestClient:
    """The same app, with NO credentials -- for testing the gate itself."""
    return TestClient(api_app)


@pytest.fixture
def enable_plugin(api_test_client: TestClient):
    """Returns a callable ``enable_plugin(plugin_id)`` that enables a plugin
    via the real ``POST /plugins/{id}/enable`` route (exercising the actual
    enable path, not a shortcut that writes config state directly).
    """

    def _enable(plugin_id: str):
        resp = api_test_client.post(f"/plugins/{plugin_id}/enable")
        assert resp.status_code == 200, resp.text
        return resp

    return _enable
