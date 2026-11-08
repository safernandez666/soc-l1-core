"""The narrator's model tags the MITRE techniques of an incident that arrived
without any: never overriding the source's own mapping, never with an id the
reference matrix does not know, and always recording the provenance."""

from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from agents.narrator_agent import NarratorAgent
from core.llm_client import LLMClient

LLM_REPLY = {
    "narrative": "Varios intentos de acceso fallidos desde una misma **IP** en pocos minutos.",
    "confidence": 72,
    "confidence_reason": "Patrón claro de fuerza bruta, pero sin confirmar origen.",
    "mitre_techniques": ["T1110.001", "Impact", "T9999"],
    "response_plan": {
        "summary": "Accesos fallidos repetidos",
        "actions": [{"action_type": "NOTIFY", "target": "soc@example.com", "automated": True, "approval_required": False}],
        "estimated_time_minutes": 15,
        "manual_steps": ["Revisar el origen"],
    },
}


def _agent(fake_broker, fake_cache, registry, fake_config_service) -> NarratorAgent:
    return NarratorAgent(
        broker=fake_broker, cache=fake_cache, registry=registry, config_service=fake_config_service,
        config={"llm_provider": "openai", "llm_openai_api_key": "k"},
    )


def _payload(techniques: list[str]) -> dict:
    return {
        "id": "INC-20261107-0100", "alert_id": "A-1", "created_at": datetime.now(timezone.utc).isoformat(),
        "title": "[brute_force] Accesos fallidos repetidos", "description": "Muchos accesos fallidos desde 203.0.113.7",
        "priority": "high", "category": "brute_force", "source_ip": "203.0.113.7", "agent_id": "042", "rule_id": "5710",
        "mitre_techniques": techniques,
    }


@pytest.mark.asyncio
async def test_an_untagged_incident_gets_valid_ids_from_the_model(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service, monkeypatch
):
    prompts = []

    async def fake_generate(self, prompt):
        prompts.append(prompt)
        return json.dumps(LLM_REPLY)

    monkeypatch.setattr(LLMClient, "generate", fake_generate)
    agent = _agent(fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service)
    assert agent.llm.is_configured

    result = await agent.process(_payload([]))

    assert "Infer them" in prompts[0] and '"mitre_techniques"' in prompts[0]
    # "Impact" is a tactic name and T9999 is not in the matrix: both dropped; at most the known ids stay.
    assert result["mitre_techniques"] == ["T1110.001"]
    assert result["mitre_techniques_source"] == "ai"
    assert result["narrative"].startswith("Varios intentos")
    # The model's confidence rides on the incident; the narrative keeps its bold.
    assert result["confidence"] == 72 and "fuerza bruta" in result["confidence_reason"]
    assert "**IP**" in result["narrative"]


@pytest.mark.asyncio
async def test_confidence_is_absent_without_a_model(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    agent = NarratorAgent(
        broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad,
        config_service=fake_config_service, config={"llm_provider": "none"},
    )
    result = await agent.process(_payload([]))
    assert result.get("confidence") is None and result.get("confidence_reason") is None


@pytest.mark.asyncio
async def test_twins_of_a_tagged_event_reuse_the_answer_without_re_inferring(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service, monkeypatch
):
    prompts = []

    async def fake_generate(self, prompt):
        prompts.append(prompt)
        return json.dumps(LLM_REPLY)

    monkeypatch.setattr(LLMClient, "generate", fake_generate)
    agent = _agent(fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service)

    first = await agent.process(_payload([]))
    twin = {**_payload([]), "id": "INC-20261107-0101", "description": "Muchos accesos fallidos desde 203.0.113.9"}
    second = await agent.process(twin)

    assert first["mitre_techniques"] == second["mitre_techniques"] == ["T1110.001"]
    assert second["mitre_techniques_source"] == "ai"
    # The second prompt still narrates, but presents the techniques as given instead of asking to infer.
    assert "Infer them" in prompts[0] and "Infer them" not in prompts[1] and "T1110.001" in prompts[1]
    cached = [k for k in fake_cache.store if k.startswith("mitre:ai-tag:")]
    assert len(cached) == 1


@pytest.mark.asyncio
async def test_the_sources_own_mapping_is_never_overwritten(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service, monkeypatch
):
    prompts = []

    async def fake_generate(self, prompt):
        prompts.append(prompt)
        return json.dumps(LLM_REPLY)

    monkeypatch.setattr(LLMClient, "generate", fake_generate)
    agent = _agent(fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service)

    result = await agent.process(_payload(["T1485"]))

    assert "mapped by the source" in prompts[0]
    assert result["mitre_techniques"] == ["T1485"]
    assert result["mitre_techniques_source"] is None


@pytest.mark.asyncio
async def test_without_a_model_nothing_is_tagged(fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service):
    agent = NarratorAgent(
        broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad,
        config_service=fake_config_service, config={"llm_provider": "none"},
    )
    result = await agent.process(_payload([]))
    assert result["mitre_techniques"] == [] and result["mitre_techniques_source"] is None
