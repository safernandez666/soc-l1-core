"""Generic EDR enricher: pulls the incident host's context from the EDR
(``plugins/edr/enricher.py``). Vendor-agnostic, runs on ``query_url`` + key.
"""

from __future__ import annotations

import pytest

import plugins.edr.client as edr_client
from plugins.edr.client import EdrConfig, query_configured
from plugins.edr.enricher import EdrEnricherPlugin, host_from_incident, summarize_host


def test_host_from_incident_prefers_agent_name():
    assert host_from_incident({"agent_name": "DC01", "agent_id": "001"}) == "DC01"
    assert host_from_incident({"agent_id": "001"}) == "001"
    assert host_from_incident({}) == ""


def test_summarize_host_maps_common_fields():
    out = summarize_host({"isolation_status": "isolated", "risk_score": 88,
                          "detections": [1, 2, 3], "platform": "Windows"})
    assert out == {"status": "isolated", "risk": 88, "detections": 3, "os": "Windows"}


def test_query_configured_needs_url_and_key():
    assert query_configured(EdrConfig(query_url="http://x", api_key="k"))
    assert not query_configured(EdrConfig(query_url="http://x"))
    assert not query_configured(EdrConfig(api_key="k"))


@pytest.mark.asyncio
async def test_enrich_returns_nothing_without_config():
    plug = EdrEnricherPlugin(EdrConfig())  # no query_url
    assert await plug.enrich({"agent_name": "DC01"}) == {}


@pytest.mark.asyncio
async def test_enrich_returns_host_context(monkeypatch):
    plug = EdrEnricherPlugin(EdrConfig(query_url="https://edr/host/{host}", api_key="k", vendor="CrowdStrike"))
    monkeypatch.setattr(edr_client, "query_host",
                        lambda cfg, host: {"status": "isolated", "risk_score": 90, "detections": [1, 2]})
    out = await plug.enrich({"agent_name": "DC01"})
    assert out["edr_host"]["host"] == "DC01" and out["edr_host"]["vendor"] == "CrowdStrike"
    assert out["edr_host"]["status"] == "isolated"
    assert out["edr_host"]["risk"] == 90 and out["edr_host"]["detections"] == 2


@pytest.mark.asyncio
async def test_enrich_surfaces_error(monkeypatch):
    plug = EdrEnricherPlugin(EdrConfig(query_url="https://edr", api_key="k"))
    monkeypatch.setattr(edr_client, "query_host", lambda cfg, host: {"error": "el EDR respondió HTTP 500"})
    out = await plug.enrich({"agent_name": "DC01"})
    assert out["edr_host"]["error"] == "el EDR respondió HTTP 500"


@pytest.mark.asyncio
async def test_test_connection_reports_missing():
    plug = EdrEnricherPlugin(EdrConfig())
    r = await plug.test_connection({})
    assert r["success"] is False and "query_url" in r["detail"]
    r2 = await plug.test_connection({"query_url": "https://edr/{host}", "api_key": "k"})
    assert r2["success"] is True
