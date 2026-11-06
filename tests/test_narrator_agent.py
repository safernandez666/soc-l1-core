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
from core.models import DESTRUCTIVE_ACTIONS, IncidentCategory, Priority


@pytest.mark.asyncio
async def test_narrator_agent_falls_back_to_heuristic_plan(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    # Providers are resolved among ENABLED plugins per incident: with wazuh
    # and ad enabled (and fortinet, which also declares block_ip, not),
    # block_ip routes to wazuh and disable_user to ad.
    from api.plugin_state import set_plugin_enabled

    await set_plugin_enabled(fake_config_service, "wazuh", True)
    await set_plugin_enabled(fake_config_service, "ad", True)
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        config_service=fake_config_service,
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


# ---------------------------------------------------------------------------
# The DESTRUCTIVE_ACTIONS backstop applies to the HEURISTIC path too
# ---------------------------------------------------------------------------
#
# Regression tests for the hole I7 opened and the coordinator caught:
# core/models.py's DESTRUCTIVE_ACTIONS docstring states the invariant
# ("a response plan's own approval_required flag does not authorize these on
# its own -- a destructive action is always treated as approval-gated
# regardless of what produced the plan"), and _generate_with_llm enforced it,
# but the heuristic planner never did. That was harmless while every planned
# action started "pending_approval" regardless; once I7 made
# approval_required live, a planner-set approval_required=False on a
# DESTRUCTIVE action would have auto-executed it with nobody in the loop.


@pytest.mark.asyncio
async def test_critical_block_ip_still_requires_approval(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    """A CRITICAL incident's BLOCK_IP must NOT be auto-approved.

    ``agents/narrator_planner.py`` sets
    ``approval_required=incident.priority != Priority.CRITICAL`` for
    BLOCK_IP, so on a CRITICAL incident the plan itself says
    ``approval_required=False, automated=True`` -- which is exactly I7's
    auto-approve condition. BLOCK_IP is in DESTRUCTIVE_ACTIONS, so the
    backstop must override the plan and keep a human in the loop.
    """
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        config={"llm_provider": "openai", "llm_openai_api_key": ""},
    )

    now = datetime.now(timezone.utc).isoformat()
    result = await agent.process({
        "id": "INC-CRIT-1",
        "alert_id": "ALERT-1",
        "created_at": now,
        "title": "[brute_force] Credential stuffing at scale",
        "description": "d",
        "priority": "critical",
        "category": "brute_force",
        "source_ip": "203.0.113.7",
        "agent_id": "042",
        "user_context": {"upn": "jdoe@example.com"},
    })

    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}

    block_ip = by_type["block_ip"]
    # The plan really does say "no approval needed" -- i.e. this test would
    # pass vacuously if the planner stopped setting that, so assert it.
    assert block_ip["action"]["approval_required"] is False
    assert block_ip["action"]["automated"] is True
    # ...and the backstop still gates it.
    assert block_ip["status"] == "pending_approval"

    # The backstop is targeted, not a blanket revert of I7: a non-destructive
    # auto action in the SAME plan is still auto-approved.
    assert by_type["notify"]["action"]["approval_required"] is False
    assert by_type["notify"]["status"] == "approved"


@pytest.mark.asyncio
async def test_intrusion_block_ip_still_requires_approval(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    """The INTRUSION branch sets ``approval_required=False`` on BLOCK_IP
    unconditionally (at any priority) -- same backstop, second code path."""
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        config={"llm_provider": "openai", "llm_openai_api_key": ""},
    )

    now = datetime.now(timezone.utc).isoformat()
    result = await agent.process({
        "id": "INC-INTR-1",
        "alert_id": "ALERT-1",
        "created_at": now,
        "title": "[intrusion] Exploit attempt against a public service",
        "description": "d",
        "priority": "high",
        "category": "intrusion",
        "source_ip": "203.0.113.7",
        "agent_id": "042",
    })

    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}
    assert by_type["block_ip"]["action"]["approval_required"] is False
    assert by_type["block_ip"]["status"] == "pending_approval"


@pytest.mark.asyncio
async def test_no_destructive_action_is_ever_auto_approved(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    """Invariant check across every category/priority the planner handles.

    Rather than enumerate the branches that happen to set
    approval_required=False today, this asserts the property itself, so a
    future planner change cannot reopen the hole unnoticed.
    """
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        config={"llm_provider": "openai", "llm_openai_api_key": ""},
    )

    destructive_values = {a.value for a in DESTRUCTIVE_ACTIONS}
    now = datetime.now(timezone.utc).isoformat()
    seen_destructive = 0

    for category in IncidentCategory:
        for priority in Priority:
            result = await agent.process({
                "id": f"INC-{category.value}-{priority.value}",
                "alert_id": "ALERT-1",
                "created_at": now,
                "title": f"[{category.value}] t",
                "description": "d",
                "priority": priority.value,
                "category": category.value,
                "source_ip": "203.0.113.7",
                "agent_id": "042",
                "user_context": {"upn": "jdoe@example.com", "is_privileged": True},
            })
            for entry in result["actions_executed"]:
                if entry["action"]["action_type"] in destructive_values:
                    seen_destructive += 1
                    assert entry["status"] == "pending_approval", (
                        f"{category.value}/{priority.value}: "
                        f"{entry['action']['action_type']} was auto-approved"
                    )

    assert seen_destructive, "the sweep planned no destructive action at all"
