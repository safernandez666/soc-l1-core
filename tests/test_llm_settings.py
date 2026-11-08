"""Narrator LLM settings from the UI: ``core/llm_settings.py``,
``GET/POST /settings/llm`` and the narrator's live reload."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from agents.narrator_agent import NarratorAgent
from api.plugin_state import LLM_SETTINGS_KEY
from core import llm_settings
from core.auth import ROLE_ANALYST, SESSION_COOKIE
from core.llm_client import LLMClient


# ---------------------------------------------------------------------------
# The module
# ---------------------------------------------------------------------------


def test_env_is_the_base_and_blanks_are_unset():
    cfg = llm_settings.config_from_env({"LLM_PROVIDER": "openai", "LLM_OPENAI_API_KEY": "k", "LLM_OPENAI_MODEL": ""})
    assert cfg["llm_provider"] == "openai" and cfg["llm_openai_api_key"] == "k"
    assert cfg["llm_openai_model"] == "gpt-4o"          # the blank did not erase the default
    assert llm_settings.describe(cfg) == {"provider": "openai", "model": "gpt-4o", "configured": True, "mode": "llm"}


def test_stored_settings_win_and_the_mask_keeps_the_stored_secret():
    base = llm_settings.config_from_env({"LLM_PROVIDER": "openai", "LLM_OPENAI_API_KEY": "from-env"})
    merged = llm_settings.merge_config(base, {"llm_openai_api_key": "from-ui", "llm_temperature": "0.1"})
    assert merged["llm_openai_api_key"] == "from-ui" and merged["llm_temperature"] == 0.1
    again = llm_settings.merge_config(merged, {"llm_openai_api_key": llm_settings.SECRET_MASK, "llm_temperature": "abc"})
    assert again["llm_openai_api_key"] == "from-ui" and again["llm_temperature"] == 0.1
    assert llm_settings.redact_config(again)["llm_openai_api_key"] == llm_settings.SECRET_MASK


def test_none_means_heuristic_and_an_unknown_provider_is_never_configured():
    assert llm_settings.describe(llm_settings.defaults())["mode"] == "heuristic"
    assert llm_settings.describe({"llm_provider": "weird"})["configured"] is False


@pytest.mark.asyncio
async def test_probe_reports_the_real_answer(monkeypatch):
    async def ok(self, prompt):
        return "OK"

    async def boom(self, prompt):
        raise ConnectionError("refused")

    cfg = {"llm_provider": "openai", "llm_openai_api_key": "k"}
    monkeypatch.setattr(LLMClient, "generate_strict", ok)
    good = await llm_settings.probe(cfg)
    assert good["success"] is True and good["model"] == "gpt-4o" and good["latency_ms"] is not None
    monkeypatch.setattr(LLMClient, "generate_strict", boom)
    bad = await llm_settings.probe(cfg)
    assert bad["success"] is False and "refused" in bad["detail"]
    missing = await llm_settings.probe({"llm_provider": "anthropic"})
    assert missing["success"] is False and "Falta" in missing["detail"]
    off = await llm_settings.probe({"llm_provider": "none"})
    assert off["success"] is True and "heurístico" in off["detail"]


# ---------------------------------------------------------------------------
# The API
# ---------------------------------------------------------------------------


def test_get_masks_the_key_and_says_where_each_value_comes_from(api_test_client: TestClient, monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "openai")
    monkeypatch.setenv("LLM_OPENAI_API_KEY", "secret-from-env")
    body = api_test_client.get("/settings/llm").json()
    assert body["config"]["llm_openai_api_key"] == llm_settings.SECRET_MASK
    assert body["provider"] == "openai" and body["mode"] == "llm"
    assert body["source"]["llm_openai_api_key"] == "env" and body["source"]["llm_openai_model"] == "default"
    assert {p["id"] for p in body["providers"]} == {"none", "openai", "anthropic", "openrouter", "ollama"}
    assert {s["key"] for s in body["schema"]} >= {"llm_provider", "llm_openai_base_url", "llm_timeout"}


def test_settings_llm_is_admin_only(api_app):
    token = api_app.state.auth_manager.make_session_token({"preferred_username": "a@test", "name": "A"}, ROLE_ANALYST)
    client = TestClient(api_app)
    client.cookies.set(SESSION_COOKIE, token)
    assert client.get("/settings/llm").status_code == 403


def test_save_tests_first_persists_and_never_leaks_through_config(
    api_test_client: TestClient, fake_config_service, monkeypatch
):
    async def boom(self, prompt):
        raise TimeoutError("slow")

    monkeypatch.setattr(LLMClient, "generate_strict", boom)
    resp = api_test_client.post("/settings/llm", json={"llm_provider": "openai", "llm_openai_api_key": "k"})
    assert resp.status_code == 409 and "slow" in resp.json()["detail"]
    assert asyncio.run(fake_config_service.get(LLM_SETTINGS_KEY)) is None

    async def ok(self, prompt):
        return "OK"

    monkeypatch.setattr(LLMClient, "generate_strict", ok)
    resp = api_test_client.post(
        "/settings/llm",
        json={"llm_provider": "openai", "llm_openai_api_key": "k", "llm_openai_base_url": "https://gw.example/v1"},
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["saved"] is True and body["mode"] == "llm" and body["config"]["llm_openai_api_key"] == llm_settings.SECRET_MASK
    stored = asyncio.run(fake_config_service.get(LLM_SETTINGS_KEY))["settings"]
    assert stored == {"llm_provider": "openai", "llm_openai_api_key": "k", "llm_openai_base_url": "https://gw.example/v1"}
    # Re-saving with the mask keeps the key; GET reflects the stored source.
    resp = api_test_client.post("/settings/llm", json={"llm_openai_api_key": llm_settings.SECRET_MASK, "llm_openai_model": "gpt-4o-mini"})
    assert resp.status_code == 200
    stored = asyncio.run(fake_config_service.get(LLM_SETTINGS_KEY))["settings"]
    assert stored["llm_openai_api_key"] == "k" and stored["llm_openai_model"] == "gpt-4o-mini"
    got = api_test_client.get("/settings/llm").json()
    assert got["source"]["llm_openai_api_key"] == "stored" and got["model"] == "gpt-4o-mini"
    assert LLM_SETTINGS_KEY not in api_test_client.get("/config").json()


# ---------------------------------------------------------------------------
# The narrator picks it up live
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_narrator_reloads_llm_settings_before_each_incident(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service, monkeypatch
):
    agent = NarratorAgent(
        broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad,
        config_service=fake_config_service, config={"llm_provider": "none"},
    )
    assert agent.llm.is_configured is False

    calls = []

    async def fake_llm(self, payload):
        calls.append(self.llm.provider)
        return None, None, [], {}   # -> heuristic fallback, the plan still comes out

    monkeypatch.setattr(NarratorAgent, "_generate_with_llm", fake_llm)
    payload = {
        "id": "INC-20261107-0001", "alert_id": "A", "created_at": datetime.now(timezone.utc).isoformat(),
        "title": "[brute_force] x", "description": "d", "priority": "high", "category": "brute_force",
        "source_ip": "203.0.113.7", "agent_id": "042", "rule_id": "5710",
    }
    assert (await agent.process(payload))["narrative"]
    assert calls == []   # nothing configured: the LLM path was never tried

    await fake_config_service.set(LLM_SETTINGS_KEY, {"settings": {"llm_provider": "openai", "llm_openai_api_key": "k"}})
    assert (await agent.process({**payload, "id": "INC-20261107-0002"}))["narrative"]
    assert calls == ["openai"] and agent.llm.is_configured is True
