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
