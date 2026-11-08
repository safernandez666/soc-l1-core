"""Threat-intel enrichers (AbuseIPDB, VirusTotal, GreyNoise, OTX) and the
aggregation of their verdicts into ``incident.threat_intel``."""

from __future__ import annotations

import httpx
import pytest

from plugins.abuseipdb.enricher import AbuseIPDBEnricher
from plugins.greynoise.enricher import GreyNoiseEnricher
from plugins.otx.enricher import OTXEnricher
from plugins.threatintel_base import EMPTY, public_ip
from plugins.virustotal.enricher import VirusTotalEnricher


# --------------------------------------------------------------------------- #
# A fake HTTP client so no test ever hits the network.
# --------------------------------------------------------------------------- #
class _FakeResp:
    def __init__(self, status: int, payload: dict) -> None:
        self.status_code = status
        self._payload = payload
        self.text = str(payload)

    def json(self) -> dict:
        return self._payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise httpx.HTTPStatusError("err", request=httpx.Request("GET", "http://x"), response=httpx.Response(self.status_code))


class _FakeClient:
    def __init__(self, resp: _FakeResp) -> None:
        self._resp = resp

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    async def get(self, *a, **k):
        return self._resp


def _wire(enricher, status: int, payload: dict, monkeypatch) -> None:
    enricher.api_key = "k"
    monkeypatch.setattr(enricher, "_client", lambda: _FakeClient(_FakeResp(status, payload)))


# --------------------------------------------------------------------------- #
def test_public_ip_skips_private_and_keeps_routable():
    assert public_ip("8.8.8.8") == "8.8.8.8"
    assert public_ip("1.1.1.1") == "1.1.1.1"
    for private in ("10.0.0.1", "192.168.1.5", "172.16.0.9", "127.0.0.1", "::1", "", None, "not-an-ip"):
        assert public_ip(private) is None


@pytest.mark.asyncio
async def test_abuseipdb_maps_score_and_threshold(monkeypatch):
    e = AbuseIPDBEnricher()
    e.min_score = 25
    _wire(e, 200, {"data": {"abuseConfidenceScore": 90, "totalReports": 42, "countryCode": "RU", "isTor": True, "usageType": "hosting"}}, monkeypatch)
    out = await e.enrich({"source_ip": "8.8.8.8"})
    assert out["source"] == "AbuseIPDB" and out["is_malicious"] is True and out["confidence_score"] == 90
    assert "tor_exit_node" in out["threat_types"] and out["details"]["total_reports"] == 42
    # Below the threshold -> not malicious.
    _wire(e, 200, {"data": {"abuseConfidenceScore": 10}}, monkeypatch)
    assert (await e.enrich({"source_ip": "8.8.8.8"}))["is_malicious"] is False


@pytest.mark.asyncio
async def test_virustotal_needs_more_than_two_engines(monkeypatch):
    e = VirusTotalEnricher()
    _wire(e, 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 5, "harmless": 80, "undetected": 15}, "country": "US"}}}, monkeypatch)
    out = await e.enrich({"source_ip": "8.8.8.8"})
    assert out["is_malicious"] is True and out["confidence_score"] == 5 and "5/100" in out["threat_types"][0]
    _wire(e, 200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 1, "harmless": 90}}}}, monkeypatch)
    assert (await e.enrich({"source_ip": "8.8.8.8"}))["is_malicious"] is False   # 1 engine != malicious


@pytest.mark.asyncio
async def test_greynoise_classification(monkeypatch):
    e = GreyNoiseEnricher()
    _wire(e, 200, {"classification": "malicious", "noise": True, "name": "Mirai"}, monkeypatch)
    out = await e.enrich({"source_ip": "8.8.8.8"})
    assert out["is_malicious"] is True and out["confidence_score"] == 85 and "internet_scanner" in out["threat_types"]
    # 404 = never observed scanning -> benign, not an error.
    _wire(e, 404, {}, monkeypatch)
    out = await e.enrich({"source_ip": "8.8.8.8"})
    assert out["is_malicious"] is False and out["details"]["seen"] is False


@pytest.mark.asyncio
async def test_otx_counts_pulses(monkeypatch):
    e = OTXEnricher()
    _wire(e, 200, {"pulse_info": {"count": 3, "pulses": [{"name": "Botnet", "tags": ["c2", "mirai"]}]}, "country_name": "CN"}, monkeypatch)
    out = await e.enrich({"source_ip": "8.8.8.8"})
    assert out["is_malicious"] is True and out["confidence_score"] == 36 and "c2" in out["threat_types"]


@pytest.mark.asyncio
async def test_enrich_skips_when_no_key_or_private_ip(monkeypatch):
    e = AbuseIPDBEnricher()
    # No key: never calls out.
    e.api_key = ""
    assert await e.enrich({"source_ip": "8.8.8.8"}) == EMPTY
    # Private IP: nothing to look up.
    _wire(e, 200, {"data": {"abuseConfidenceScore": 90}}, monkeypatch)
    assert await e.enrich({"source_ip": "192.168.1.5"}) == EMPTY
    assert await e.enrich({"source_ip": None}) == EMPTY


@pytest.mark.asyncio
async def test_test_connection_reports_bad_key(monkeypatch):
    e = AbuseIPDBEnricher()
    assert (await e.test_connection({"api_key": ""}))["success"] is False
    monkeypatch.setattr(e, "_client", lambda: _FakeClient(_FakeResp(401, {})))
    res = await e.test_connection({"api_key": "bad"})
    assert res["success"] is False and "inválida" in res["detail"]


def test_fold_aggregates_several_sources_into_threat_intel(fake_broker, fake_cache):
    """AbuseIPDB (malicious, 90) + GreyNoise (benign, 0) on one incident →
    one ThreatIntel: malicious if any says so, highest confidence, both
    sources named and kept under details."""
    from agents.enrichment_agent import EnrichmentAgent

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry={})
    merged: dict = {}
    agent._apply_threat_intel_result(merged, {
        "source": "AbuseIPDB", "is_malicious": True, "confidence_score": 90,
        "threat_types": ["tor_exit_node"], "details": {"country": "RU"},
    })
    agent._apply_threat_intel_result(merged, {
        "source": "GreyNoise", "is_malicious": False, "confidence_score": 0,
        "threat_types": [], "details": {"classification": "benign"},
    })
    # A "nothing checked" result contributes nothing.
    agent._apply_threat_intel_result(merged, EMPTY)

    ti = merged["threat_intel"]
    assert ti["is_malicious"] is True and ti["confidence_score"] == 90
    assert ti["source"] == "AbuseIPDB + GreyNoise"
    assert ti["threat_types"] == ["tor_exit_node"]
    assert set(ti["details"]["sources"]) == {"AbuseIPDB", "GreyNoise"}
    assert ti["details"]["AbuseIPDB"]["country"] == "RU"


def test_plugins_endpoint_exposes_card_metadata(api_test_client):
    plugins = {p["id"]: p for p in api_test_client.get("/plugins").json()}
    assert {"abuseipdb", "virustotal", "greynoise", "otx"} <= set(plugins)
    vt = plugins["virustotal"]
    assert vt["category"] == "threat-intel" and vt["icon"] == "/static/assets/plugins/virustotal.svg"
    assert "VirusTotal" in vt["description"] or "motores" in vt["description"]
    # Existing plugins got metadata too, with a category fallback never empty.
    assert plugins["wazuh"]["category"] and plugins["ad"]["category"]
