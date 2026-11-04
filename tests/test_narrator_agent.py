"""Smoke test for the ported NarratorAgent -- not part of the brief's
required tests, added because Step 7 ("port + run the full suite")
otherwise leaves narrator_agent.py/narrator_planner.py completely
unexercised by anything.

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
async def test_narrator_agent_falls_back_to_heuristic_plan(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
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

    # Finding 2: the plan's actions must be promoted into actions_executed,
    # or api/main.py's approve route always sees an empty list and 400s with
    # "No pending actions to approve".
    assert result["actions_executed"], "response_plan.actions was not promoted"
    assert len(result["actions_executed"]) == len(result["response_plan"]["actions"])

    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}

    # I7 (final review): the initial status must honour the plan's own
    # automated/approval_required flags instead of gating everything. The
    # heuristic planner's NOTIFY is automated + approval_required=False, so
    # it starts "approved"; the destructive ones still start pending.
    # (This assertion previously required "pending_approval" for EVERY
    # entry -- that was the bug I7 fixes, so it was updated, not dropped.)
    assert by_type["notify"]["status"] == "approved"
    assert by_type["block_ip"]["status"] == "pending_approval"
    assert by_type["disable_user"]["status"] == "pending_approval"

    # Finding 3/4: the heuristic planner's DISABLE_USER action (brute_force +
    # user_context, both present above) must carry a provider_id and a
    # sam_account_name derived from the UPN, not just the bare UPN target.
    # The provider_id now comes from the registry's manifests (C1), not a
    # hardcoded map in core/models.py.
    disable_user_action = by_type["disable_user"]["action"]
    assert disable_user_action["provider_id"] == "ad"
    assert disable_user_action["target"] == "jdoe@example.com"
    assert disable_user_action["parameters"]["sam_account_name"] == "jdoe"

    # C4: no action may carry an unresolved template placeholder as its
    # target, and a containment action must carry the plugin's own param key.
    block_ip_action = by_type["block_ip"]["action"]
    assert block_ip_action["provider_id"] == "wazuh"
    assert block_ip_action["target"] == "203.0.113.7"
    assert block_ip_action["parameters"]["ip"] == "203.0.113.7"
    for entry in result["actions_executed"]:
        assert "{" not in entry["action"]["target"], entry["action"]


@pytest.mark.asyncio
async def test_every_planned_action_is_routed_by_the_registry(
    fake_broker, fake_cache, make_loaded_plugin
):
    """C1's "zero edits outside plugins/<id>/" constraint, as a regression test.

    Found by a scratch check with a throwaway third action plugin: the
    planner's NOTIFY/CREATE_TICKET branches used to construct
    ``ResponseAction`` without a ``provider_id`` at all, so a newly
    installed plugin declaring ``action_types: [notify]`` was correctly
    entered in the provider map and then never used. Every action the
    planner emits must take its provider_id from the map -- including the
    ones no plugin happens to back today.
    """
    registry = {
        "pager": make_loaded_plugin(
            "pager", types=["action"], action_types=["notify", "create_ticket"]
        ),
        "netblock": make_loaded_plugin(
            "netblock", types=["action"], action_types=["block_ip"]
        ),
    }
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        config={"llm_provider": "openai", "llm_openai_api_key": ""},
    )

    now = datetime.now(timezone.utc).isoformat()
    result = await agent.process({
        "id": "INC-ROUTE-1",
        "alert_id": "ALERT-1",
        "created_at": now,
        "title": "[suspicious_activity] Anomalous behaviour",
        "description": "d",
        "priority": "high",
        "category": "suspicious_activity",
        "source_ip": "203.0.113.7",
        "agent_id": "042",
    })

    by_type = {a["action"]["action_type"]: a["action"] for a in result["actions_executed"]}
    assert by_type["notify"]["provider_id"] == "pager"
    assert by_type["create_ticket"]["provider_id"] == "pager"
