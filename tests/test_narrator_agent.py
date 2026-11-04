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
        # Finding 1 regression check: EnrichmentAgent hands narrator a
        # payload that already carries enrichment_sources -- it must
        # survive the Incident(**payload) round-trip, not be dropped.
        "enrichment_sources": ["wazuh", "ad"],
        "user_context": {"upn": "jdoe@example.com", "display_name": "Jane Doe"},
    }

    result = await agent.process(incident_payload)

    assert result is not None
    assert result["narrative"]
    assert result["response_plan"]["actions"]
    assert result["status"] == "in_progress"
    assert fake_cache.store[f"incident:{result['id']}"]

    # Finding 1: enrichment_sources must be persisted, not silently dropped.
    assert result["enrichment_sources"] == ["wazuh", "ad"]

    # Finding 2: the plan's actions must be promoted into actions_executed
    # as pending-approval entries, or api/main.py's approve route always
    # sees an empty list and 400s with "No pending actions to approve".
    assert result["actions_executed"], "response_plan.actions was not promoted"
    assert len(result["actions_executed"]) == len(result["response_plan"]["actions"])
    assert all(a["status"] == "pending_approval" for a in result["actions_executed"])

    # Finding 3/4: the heuristic planner's DISABLE_USER action (brute_force +
    # user_context, both present above) must carry a provider_id and a
    # sam_account_name derived from the UPN, not just the bare UPN target.
    disable_user_entries = [
        a
        for a in result["actions_executed"]
        if a["action"]["action_type"] == "disable_user"
    ]
    assert disable_user_entries, "expected a disable_user action in the brute_force plan"
    disable_user_action = disable_user_entries[0]["action"]
    assert disable_user_action["provider_id"] == "ad"
    assert disable_user_action["target"] == "jdoe@example.com"
    assert disable_user_action["parameters"]["sam_account_name"] == "jdoe"
