"""The chain the final whole-branch review found was never tested as a chain.

Every stage had its own test, and every stage passed, while the pipeline
did not actually compose: enrichment wrote results into fields the model
dropped, the AD enricher read a key nothing ever set, and the planner
emitted ``target="{source_ip}"`` template strings that nothing resolved. So
each individual green test was compatible with an end-to-end flow that
could not work.

This module drives the real agents in sequence -- triage -> enrichment ->
narration -> execution -- passing each stage's real output dict to the next,
exactly as RabbitMQ would, and asserts the thing the review actually cares
about: a ``DISABLE_USER`` action reaching the action plugin with a real
``sam_account_name`` derived from a directory lookup, and a ``BLOCK_IP``
with the incident's real source IP.

Deliberately plugin-agnostic: the plugins are stubs named ``directory`` and
``netblock`` (``make_loaded_plugin``/``RecordingEnricher``/``RecordingAction``
from ``tests/conftest.py``), with no vendor in sight. If any of this only
worked for plugin ids literally called ``ad``/``wazuh``, these tests fail --
which is the point.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.enrichment_agent import EnrichmentAgent
from agents.executor_agent import ExecutorAgent
from agents.narrator_agent import NarratorAgent
from agents.triage_agent import TriageAgent
from api.plugin_state import set_plugin_enabled
from core.models import ACCOUNT_RESOLUTION_EXACT, Incident
from plugins.ad.ldap_client import ADUser

HEURISTIC_ONLY = {"llm_provider": "openai", "llm_openai_api_key": ""}

DIRECTORY_ACCOUNT = ADUser(
    dn="CN=Jane Doe,OU=Staff,DC=example,DC=local",
    sam="jdoe",
    display_name="Jane Doe",
    mail="jdoe@example.com",
    department="Finance",
    title="Analyst",
    member_of=["CN=Finance,DC=example,DC=local"],
    account_enabled=True,
    locked_out=False,
    user_account_control=512,
)

BRUTE_FORCE_ALERT = {
    "id": "ALERT-E2E-1",
    "timestamp": "2026-11-04T09:00:00+00:00",
    "agent_id": "042",
    "agent_name": "dc01",
    "rule_id": "60122",
    "rule_description": "Multiple Windows Logon Failures (Possible Brute Force)",
    "rule_level": 10,
    "source_ip": "203.0.113.50",
    "user": "jdoe",
    "mitre_techniques": ["T1110"],
    "full_log": "Multiple failed logons for jdoe from 203.0.113.50",
}


@pytest.fixture
def pipeline_registry(make_loaded_plugin):
    """A two-plugin registry: a directory (enricher + identity actions) and
    a network blocker (action only). No vendor names anywhere.
    """
    registry = {
        "directory": make_loaded_plugin(
            "directory",
            types=["enricher", "action"],
            action_types=["disable_user", "reset_password"],
        ),
        "netblock": make_loaded_plugin(
            "netblock", types=["action"], action_types=["block_ip", "isolate_host"]
        ),
    }
    registry["directory"].module.enricher.result = {"ad_user": DIRECTORY_ACCOUNT}
    # Real (non-dry-run) result envelopes, one in each of the two shapes the
    # executor has to normalize (I2): a directory-shaped one carrying its own
    # ``message``, and an active-response-shaped one carrying none.
    registry["directory"].module.action.result = {
        "status": "executed",
        "ok": True,
        "action": "disable_user",
        "target_sam": "jdoe",
        "target_dn": DIRECTORY_ACCOUNT.dn,
        "message": "account disabled",
    }
    registry["netblock"].module.action.result = {
        "status": "executed",
        "accepted": True,
        "command": "firewall-drop",
        "agents_list": "000",
        "status_code": 200,
    }
    return registry


async def _run_to_narration(broker, cache, registry, config_service=None, alert=None):
    """triage -> enrichment -> narration, handing each output to the next."""
    triaged = await TriageAgent(broker=broker, cache=cache).process(dict(alert or BRUTE_FORCE_ALERT))
    assert triaged is not None

    enriched = await EnrichmentAgent(
        broker=broker, cache=cache, registry=registry, config_service=config_service
    ).process(triaged)
    assert enriched is not None

    narrated = await NarratorAgent(
        broker=broker,
        cache=cache,
        registry=registry,
        config_service=config_service,
        config=HEURISTIC_ONLY,
    ).process(enriched)
    assert narrated is not None
    return triaged, enriched, narrated


@pytest.mark.asyncio
async def test_bruteforce_alert_becomes_a_disable_user_action_with_a_real_sam(
    fake_broker, fake_cache, pipeline_registry
):
    triaged, enriched, narrated = await _run_to_narration(
        fake_broker, fake_cache, pipeline_registry
    )

    # Triage classified it and kept the identifiers the later stages need.
    assert triaged["category"] == "brute_force"
    assert triaged["priority"] in ("high", "critical")
    assert triaged["user"] == "jdoe"
    assert triaged["source_ip"] == "203.0.113.50"

    # Enrichment resolved the account and populated the TYPED fields the
    # planner reads (C3) -- not just an untyped blob the model drops.
    assert enriched["enrichment_sources"] == ["directory"]
    assert enriched["account_resolution"] == ACCOUNT_RESOLUTION_EXACT
    assert enriched["user_context"]["upn"] == "jdoe@example.com"
    # And it survives the Incident(**payload) round-trip the narrator does.
    assert Incident(**enriched).user_context is not None

    # Narration turned the identity context into a real, executable action.
    by_type = {entry["action"]["action_type"]: entry for entry in narrated["actions_executed"]}
    assert "disable_user" in by_type, (
        "the brute-force plan must contain DISABLE_USER once the directory "
        "lookup resolved the account"
    )

    disable_user = by_type["disable_user"]["action"]
    assert disable_user["provider_id"] == "directory"
    assert disable_user["target"] == "jdoe@example.com"
    assert disable_user["parameters"]["sam_account_name"] == "jdoe"

    block_ip = by_type["block_ip"]["action"]
    assert block_ip["provider_id"] == "netblock"
    assert block_ip["target"] == "203.0.113.50"
    assert block_ip["parameters"]["ip"] == "203.0.113.50"

    # No unresolved template placeholder survived into any action (C4).
    for entry in narrated["actions_executed"]:
        assert "{" not in entry["action"]["target"], entry["action"]


@pytest.mark.asyncio
async def test_the_approved_disable_user_reaches_the_plugin_with_the_right_params(
    fake_broker, fake_cache, pipeline_registry
):
    """The end of the chain: approve the planned DISABLE_USER the way
    ``api/main.py`` does and confirm the action plugin is handed the
    directory-derived ``sam_account_name`` -- the exact mismatch
    (``params["target"]`` vs ``params["sam_account_name"]``) that made this
    scenario impossible before.
    """
    _, _, narrated = await _run_to_narration(fake_broker, fake_cache, pipeline_registry)

    # Approve every pending action, as the approve-all route does.
    for entry in narrated["actions_executed"]:
        if entry["status"] == "pending_approval":
            entry["status"] = "approved"
    await fake_cache.set_json(f"incident:{narrated['id']}", narrated)

    executed = await ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=pipeline_registry,
        dry_run=False,
    ).process({"id": narrated["id"], "actions_executed": narrated["actions_executed"]})

    directory_calls = pipeline_registry["directory"].module.action.calls
    assert directory_calls, "the directory action plugin was never dispatched to"
    action_dict, dry_run = directory_calls[0]
    assert dry_run is False
    assert action_dict["action_type"] == "disable_user"
    assert action_dict["params"]["sam_account_name"] == "jdoe"

    netblock_calls = pipeline_registry["netblock"].module.action.calls
    assert netblock_calls, "the network action plugin was never dispatched to"
    assert netblock_calls[0][0]["params"]["ip"] == "203.0.113.50"

    # Both are recorded on the incident with a non-null message (I2) and a
    # real, non-dry-run status (C4).
    by_type = {entry["action"]["action_type"]: entry for entry in executed["actions_executed"]}
    assert by_type["disable_user"]["status"] in ("success", "failed")
    assert by_type["disable_user"]["result_message"]


@pytest.mark.asyncio
async def test_the_whole_chain_honours_the_marketplace_toggles(
    fake_broker, fake_cache, fake_config_service, pipeline_registry
):
    """With a config service wired, a plugin an operator has not enabled
    takes no part in the pipeline at all (C2): it does not enrich, so the
    identity context never appears, so no identity action is planned, and
    it is never dispatched to.
    """
    await set_plugin_enabled(fake_config_service, "netblock", True)
    # "directory" deliberately left disabled.

    _, enriched, narrated = await _run_to_narration(
        fake_broker, fake_cache, pipeline_registry, config_service=fake_config_service
    )

    assert pipeline_registry["directory"].module.enricher.calls == []
    assert enriched["enrichment_sources"] == []
    # Triage's model_dump carries the field as None; nothing filled it in.
    assert enriched["user_context"] is None

    planned = {entry["action"]["action_type"] for entry in narrated["actions_executed"]}
    assert "disable_user" not in planned, (
        "no identity action should be planned when nothing resolved an identity"
    )
    # The enabled plugin's action is still planned and routable.
    assert "block_ip" in planned


@pytest.mark.asyncio
async def test_an_alert_with_no_source_ip_plans_no_unaimable_block(
    fake_broker, fake_cache, pipeline_registry
):
    """C4's "skip rather than emit an unaimable action" rule, end to end."""
    alert = dict(BRUTE_FORCE_ALERT, id="ALERT-E2E-2", source_ip=None)

    _, _, narrated = await _run_to_narration(
        fake_broker, fake_cache, pipeline_registry, alert=alert
    )

    planned = {entry["action"]["action_type"] for entry in narrated["actions_executed"]}
    assert "block_ip" not in planned
    # ...and the gap is surfaced to a human instead of disappearing.
    assert any("no source IP" in step for step in narrated["response_plan"]["manual_steps"])


@pytest.mark.asyncio
async def test_non_gated_actions_start_approved_and_gated_ones_do_not(
    fake_broker, fake_cache, pipeline_registry
):
    """I7, end to end: the planner's own automated/approval_required
    distinctions survive into ``actions_executed``'s initial statuses.
    """
    _, _, narrated = await _run_to_narration(fake_broker, fake_cache, pipeline_registry)

    by_type = {entry["action"]["action_type"]: entry for entry in narrated["actions_executed"]}
    notify = by_type["notify"]
    assert notify["action"]["approval_required"] is False
    assert notify["action"]["automated"] is True
    assert notify["status"] == "approved"

    disable_user = by_type["disable_user"]
    assert disable_user["action"]["approval_required"] is True
    assert disable_user["status"] == "pending_approval"


@pytest.mark.asyncio
async def test_the_persisted_incident_validates_against_the_model(
    fake_broker, fake_cache, pipeline_registry
):
    """Whatever ends up in Redis must still be a valid ``Incident`` -- the
    enrichment blob included (it holds flattened plugin objects).
    """
    _, _, narrated = await _run_to_narration(fake_broker, fake_cache, pipeline_registry)

    stored = await fake_cache.get_json(f"incident:{narrated['id']}")
    incident = Incident(**stored)
    assert incident.enrichment["directory"]["ad_user"]["sam"] == "jdoe"
    assert incident.enrichment_sources == ["directory"]
    assert incident.narrative
    assert incident.response_plan is not None
    # Sanity: the timestamps round-tripped as real datetimes.
    assert isinstance(incident.updated_at, datetime)
    assert incident.updated_at.replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc)
