"""Smoke test for the ported NarratorAgent -- not part of the brief's
required tests, added because Step 7 ("port + run the full suite")
otherwise leaves narrator_agent.py/narrator_planner.py/narrator_playbook_loader.py
completely unexercised by anything.

Forces the heuristic (non-LLM) path deterministically: ``llm_provider`` is
set to a provider with no configured credentials, so ``LLMClient.is_configured``
is False and no network call is attempted (avoiding a dependency on an
Ollama/OpenAI server being reachable in the test environment).
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.narrator_agent import NarratorAgent


@pytest.mark.asyncio
async def test_narrator_agent_falls_back_to_heuristic_plan(fake_broker, fake_cache):
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        config={"llm_provider": "openai", "llm_openai_api_key": ""},
    )
    assert agent.llm.is_configured is False

    now = datetime.now(timezone.utc).isoformat()
    incident_payload = {
        "id": "INC-20261104-0001",
        "alert_id": "ALERT-1",
        "created_at": now,
        "title": "[brute_force] Multiple authentication failures",
        "description": "Alert from web01: multiple authentication failures",
        "priority": "high",
        "category": "brute_force",
        "source_ip": "203.0.113.7",
        "agent_id": "042",
        "rule_id": "5710",
    }

    result = await agent.process(incident_payload)

    assert result is not None
    assert result["narrative"]
    assert result["response_plan"]["actions"]
    assert result["status"] == "in_progress"
    assert fake_cache.store[f"incident:{result['id']}"]
