"""``GET /mitre/advisor``: observed-vs-covered evidence, the heuristic ranking
without an LLM, the model's recommendation when one is configured (ids it
invents are dropped), and the one-hour cache."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta

import pytest

from api.plugin_state import LLM_SETTINGS_KEY
from core.llm_client import LLMClient


def _seed(fake_cache, incident_id: str, techniques: list[str], days_ago: int = 0, category: str = "brute_force") -> None:
    created = (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()
    asyncio.run(fake_cache.set_json(f"incident:{incident_id}", {
        "id": incident_id, "created_at": created, "category": category,
        "mitre_techniques": techniques, "status": "open", "priority": "high", "title": incident_id,
    }))


@pytest.fixture(autouse=True)
def _no_llm_from_env(monkeypatch):
    for name in ("LLM_PROVIDER", "LLM_OPENAI_API_KEY", "LLM_ANTHROPIC_API_KEY", "LLM_OPENROUTER_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def test_evidence_crosses_observed_with_enabled_coverage(api_test_client, fake_cache, enable_plugin):
    enable_plugin("wazuh")                       # covers T1110, T1190, ... ; ad (T1098) stays disabled
    _seed(fake_cache, "INC-1", ["T1110", "T1098"])
    _seed(fake_cache, "INC-2", ["T1098"], category="account")
    _seed(fake_cache, "INC-3", ["T1098"], days_ago=2)
    _seed(fake_cache, "INC-4", [])               # untagged
    _seed(fake_cache, "INC-OLD", ["T1566"], days_ago=90)   # outside the window

    body = api_test_client.get("/mitre/advisor?days=30").json()
    assert body["mode"] == "heuristic" and body["cached"] is False and "sin ia" in body["notice"].lower()
    assert body["incidents_in_window"] == 4 and body["incidents_untagged"] == 1
    observed = {o["technique_id"]: o for o in body["observed"]}
    assert observed["T1098"]["count"] == 3 and observed["T1098"]["covered"] is False
    # Both directory plugins can respond to Account Manipulation, so both are
    # candidates to cover it (ad on-prem, entra in the cloud).
    assert observed["T1098"]["candidates"] == ["ad", "entra"] and observed["T1098"]["name"] == "Account Manipulation"
    assert observed["T1110"]["covered"] is True and observed["T1110"]["covered_by"] == ["wazuh"]
    assert [g["technique_id"] for g in body["gaps"]] == ["T1098"]
    assert "T1190" in {i["technique_id"] for i in body["idle_coverage"]}
    rec = body["recommendations"][0]
    assert rec["technique_id"] == "T1098" and rec["priority"] == "alta" and "ad" in rec["how"]
    assert rec["evidence"]["count"] == 3 and "INC-1" in rec["evidence"]["sample_incidents"]


def test_names_and_sub_techniques_from_the_source_are_handled(api_test_client, fake_cache, enable_plugin):
    """What the lab really had: tactic/technique NAMES mixed with ids, and
    sub-technique ids the top-level matrix does not list."""
    enable_plugin("wazuh")                       # declares T1560 (parent of T1560.001)
    _seed(fake_cache, "INC-1", ["Impact", "T1565.001", "Stored Data Manipulation"])
    _seed(fake_cache, "INC-2", ["T1560.001", "Defense Evasion"])
    body = api_test_client.get("/mitre/advisor?days=30").json()
    ids = [o["technique_id"] for o in body["observed"]]
    assert ids == ["T1565.001", "T1560.001"]     # names dropped, sub ids kept
    observed = {o["technique_id"]: o for o in body["observed"]}
    # The top-level matrix names the parent (T1565 "Data Manipulation"); the sub id is shown.
    assert observed["T1565.001"]["name"] == "Data Manipulation (sub-técnica .001)"
    assert observed["T1560.001"]["covered"] is True and observed["T1560.001"]["covered_by"] == ["wazuh"]
    assert [g["technique_id"] for g in body["gaps"]] == ["T1565.001"]
    assert "T1560" not in {i["technique_id"] for i in body["idle_coverage"]}
    assert body["incidents_untagged"] == 0


def test_llm_mode_ranks_with_rationale_and_drops_invented_techniques(
    api_test_client, fake_cache, fake_config_service, enable_plugin, monkeypatch
):
    enable_plugin("wazuh")
    _seed(fake_cache, "INC-1", ["T1098"])
    asyncio.run(fake_config_service.set(LLM_SETTINGS_KEY, {"settings": {"llm_provider": "openai", "llm_openai_api_key": "k"}}))
    prompts = []

    async def fake_generate(self, prompt):
        prompts.append(prompt)
        return "```json\n" + json.dumps({
            "summary": "Cobertura parcial; la manipulación de cuentas no está cubierta.",
            "recommendations": [
                {"technique_id": "T1098", "priority": "alta", "why": "1 incidente, sin cobertura", "how": "habilitar ad"},
                {"technique_id": "T9999", "priority": "alta", "why": "inventada", "how": "-"},
                # T1110 is covered by wazuh; 'notify' does not declare it: the how gets grounded.
                {"technique_id": "T1110", "priority": "baja", "why": "cubierta", "how": "Habilitar el plugin 'notify' para cubrirla"},
            ],
            "next_steps": ["Habilitar el plugin ad"],
        }) + "\n```"

    monkeypatch.setattr(LLMClient, "generate_strict", fake_generate)
    body = api_test_client.get("/mitre/advisor?days=30").json()
    assert body["mode"] == "llm" and body["provider"] == "openai" and body["model"] == "gpt-4o"
    assert "manipulación" in body["summary"]
    assert [r["technique_id"] for r in body["recommendations"]] == ["T1098", "T1110"]   # T9999 dropped
    first, second = body["recommendations"]
    assert first["name"] == "Account Manipulation" and first["how"] == "habilitar ad" and first["how_adjusted"] is False
    assert second["how_adjusted"] is True and "wazuh" in second["how"] and "notify" not in second["how"]
    assert "Reglas sobre plugins" in prompts[0]
    assert body["next_steps"] == ["Habilitar el plugin ad"]
    assert "T1098" in prompts[0] and "T9999" not in prompts[0] and "JSON" in prompts[0]


def test_llm_failure_falls_back_honestly(api_test_client, fake_cache, fake_config_service, monkeypatch):
    _seed(fake_cache, "INC-1", ["T1098"])
    asyncio.run(fake_config_service.set(LLM_SETTINGS_KEY, {"settings": {"llm_provider": "openai", "llm_openai_api_key": "k"}}))

    async def boom(self, prompt):
        raise TimeoutError("slow")

    monkeypatch.setattr(LLMClient, "generate_strict", boom)
    body = api_test_client.get("/mitre/advisor").json()
    assert body["mode"] == "heuristic" and "no respondió" in body["notice"] and "slow" in body["notice"]
    assert body["recommendations"][0]["technique_id"] == "T1098"


def test_result_is_cached_for_an_hour_and_refresh_recomputes(api_test_client, fake_cache):
    _seed(fake_cache, "INC-1", ["T1098"])
    first = api_test_client.get("/mitre/advisor?days=7").json()
    assert first["cached"] is False
    _seed(fake_cache, "INC-2", ["T1566"])
    again = api_test_client.get("/mitre/advisor?days=7").json()
    assert again["cached"] is True and len(again["observed"]) == 1
    fresh = api_test_client.get("/mitre/advisor?days=7&refresh=1").json()
    assert fresh["cached"] is False and len(fresh["observed"]) == 2
