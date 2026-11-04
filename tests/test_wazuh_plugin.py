"""Tests for the Wazuh plugin (connector, enricher, action).

``wazuh_test_client`` wraps ``plugins.wazuh.connector.app`` (a small FastAPI
app exposing ``POST /webhook/wazuh``) in an ``httpx.AsyncClient`` over
``ASGITransport`` so webhook tests can ``await client.post(...)`` directly,
without a running server. The broker is the repo's existing ``FakeBroker``
fixture (``tests/conftest.py``) wired onto ``app.state.broker`` so publish
calls never touch a real RabbitMQ.
"""

from __future__ import annotations

import importlib

import httpx
import pytest

# ``plugins/wazuh/__init__.py`` re-exports a module-level ``connector``
# *instance* (required by the plugin contract), which shadows the
# ``plugins.wazuh.connector`` *submodule* as a dotted attribute once the
# package has been imported. ``importlib.import_module`` always returns the
# submodule straight from ``sys.modules``, so it is used here instead of
# ``import plugins.wazuh.connector as ...`` to reliably reach the FastAPI
# ``app`` object defined in the submodule.
wazuh_connector = importlib.import_module("plugins.wazuh.connector")


@pytest.fixture
async def wazuh_test_client(fake_broker):
    wazuh_connector.app.state.broker = fake_broker
    wazuh_connector.app.state.webhook_secret = "test-secret"
    transport = httpx.ASGITransport(app=wazuh_connector.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        yield client


@pytest.mark.asyncio
async def test_webhook_rejects_bad_signature(wazuh_test_client):
    resp = await wazuh_test_client.post(
        "/webhook/wazuh", json={"rule": {"id": "1"}},
        headers={"X-Wazuh-Signature": "sha256=deadbeef"},
    )
    assert resp.status_code == 401


@pytest.mark.asyncio
async def test_block_ip_rejects_wildcard_agents_list():
    from plugins.wazuh.action import WazuhActiveResponse

    ar = WazuhActiveResponse(api_url="http://manager", username="u", password="p")
    with pytest.raises(ValueError, match="agents_list"):
        await ar.block_ip(ip="1.2.3.4", agents_list="")


@pytest.mark.asyncio
async def test_get_user_activity_returns_user_activity(monkeypatch):
    """Smoke test: a successful indexer lookup returns a ``UserActivity``."""
    from plugins.wazuh.enricher import UserActivity, WazuhActivityClient

    empty_hits = {"hits": {"total": {"value": 0}, "hits": []}}
    vpn_hits = {
        "hits": {
            "total": {"value": 1},
            "hits": [
                {"_source": {"timestamp": "2026-06-25T12:40:08.123+0000",
                              "data": {"remip": "10.0.0.5", "srccountry": "Argentina"}}}
            ],
        }
    }

    async def fake_post(self, url, json=None, auth=None, **kwargs):
        query = json or {}
        is_vpn = query.get("query", {}).get("bool", {}).get("filter", [{}])[0].get(
            "term", {}
        ).get("data.dstuser") is not None
        payload = vpn_hits if is_vpn else empty_hits
        return httpx.Response(200, json=payload, request=httpx.Request("POST", url))

    monkeypatch.setattr(httpx.AsyncClient, "post", fake_post)

    client = WazuhActivityClient(base_url="http://indexer:9200", username="u", password="p")
    activity = await client.get_user_activity("alice")

    assert isinstance(activity, UserActivity)
    assert activity.total_sessions == 1
    assert activity.vpn_sessions == 1


# ---------------------------------------------------------------------------
# C2: the marketplace config must actually reach the vendor clients
# ---------------------------------------------------------------------------


def test_action_reconfigure_applies_config_and_inherits_unset_fields(monkeypatch):
    monkeypatch.setenv("WAZUH_API_URL", "https://env-manager:55000")
    monkeypatch.setenv("WAZUH_API_USER", "env-user")
    monkeypatch.setenv("WAZUH_API_PASSWORD", "env-pass")
    monkeypatch.setenv("WAZUH_AR_BLOCK_AGENTS", "007")

    from plugins.wazuh.action import WazuhActionPlugin

    plugin = WazuhActionPlugin()
    assert plugin._client.api_url == "https://env-manager:55000"

    # An operator overrides the URL and leaves the credentials blank: the
    # blank fields must NOT blank out the environment-derived values, and
    # each credential is inherited independently.
    plugin.reconfigure({"url": "https://ui-manager:55000", "user": "", "password": "",
                        "ar_block_agents": "", "verify_ssl": True})
    assert plugin._client.api_url == "https://ui-manager:55000"
    assert plugin._username == "env-user"
    assert plugin._password == "env-pass"
    assert plugin._client.block_agents == "007"
    assert plugin._client.verify_ssl is True

    # Overriding only the username keeps the password.
    plugin.reconfigure({"user": "ui-user"})
    assert plugin._username == "ui-user"
    assert plugin._password == "env-pass"


def test_enricher_reconfigure_reads_the_indexer_block(monkeypatch):
    monkeypatch.setenv("WAZUH_INDEXER_URL", "https://env-indexer:9200")

    from plugins.wazuh.enricher import WazuhEnricherPlugin

    plugin = WazuhEnricherPlugin()
    assert plugin._client.base_url == "https://env-indexer:9200"

    plugin.reconfigure({"indexer_url": "https://ui-indexer:9200", "indexer_user": "svc",
                        "indexer_password": "pw", "indexer_verify_ssl": True})
    assert plugin._client.base_url == "https://ui-indexer:9200"
    assert plugin._client._auth == ("svc", "pw")
    assert plugin._client._verify_ssl is True


@pytest.mark.asyncio
async def test_enricher_does_not_call_an_unconfigured_indexer():
    """No indexer URL = nothing to query: return "not looked up" instead of
    spending a connection attempt on an empty URL."""
    from plugins.wazuh.enricher import WazuhActivityClient, WazuhEnricherPlugin

    plugin = WazuhEnricherPlugin(
        client=WazuhActivityClient(base_url="", username="", password="")
    )
    assert await plugin.enrich({"user": "alice"}) == {"user_activity": None}


# ---------------------------------------------------------------------------
# C4: refuse to call the vendor with a missing required parameter
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_block_ip_without_an_ip_is_refused_before_any_network_call():
    from plugins.wazuh.action import WazuhActionPlugin

    plugin = WazuhActionPlugin()
    result = await plugin.execute({"action_type": "block_ip", "params": {}}, dry_run=False)
    assert result["status"] == "failed"
    assert result["ok"] is False
    assert "missing required parameter: ip" in result["error"]


@pytest.mark.asyncio
async def test_isolate_host_without_an_agent_id_is_refused():
    from plugins.wazuh.action import WazuhActionPlugin

    plugin = WazuhActionPlugin()
    result = await plugin.execute({"action_type": "isolate_host", "params": {}}, dry_run=False)
    assert result["status"] == "failed"
    assert "missing required parameter: agent_id" in result["error"]
