"""Tests for the configurable guardrail rule system (``agents/guardrails.py``)
and its two enforcement points (``agents/narrator_agent.py``'s
``_initial_status`` / ``agents/executor_agent.py``'s ``_dispatch_action_spec``).

The CRUD API for these rules is tested separately in
``tests/test_guardrails_api.py``.

Three properties this file exists to pin down, in order of how much damage
their regression would do:

1. **A ``"block"`` rule is an absolute veto at dispatch time.** Even an
   action a human already approved must never reach the plugin's
   ``execute()`` -- asserted by checking the recording plugin's ``calls``
   list is empty, not merely that the result says "failed".
2. **A ``"require_approval"`` rule generalizes the hardcoded
   ``DESTRUCTIVE_ACTIONS`` floor** to any action type, without replacing it.
3. **Zero configured rules == today's behaviour, exactly.** The
   ``DESTRUCTIVE_ACTIONS`` backstop and the executor's dispatch path are
   untouched when no rule matches (the existing suites in
   ``tests/test_narrator_agent.py`` / ``tests/test_executor_agent.py`` cover
   this at length; the two tests at the bottom of this file assert it
   explicitly against a *wired but empty* config service, which is the
   production default before an operator creates a first rule).

The account-scoped ``sam_account_names`` filter (added later) is covered on
both axes: as a filter dimension of its own, and end-to-end through the one
rule production seeds with it (``api.guardrails.ensure_default_guardrails``,
whose idempotency is tested in ``tests/test_guardrails_api.py``) -- using
the real seeded rule rather than a hand-rolled copy, so a drift between the
default and what it is meant to stop fails a test here.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.executor_agent import ExecutorAgent
from agents.guardrails import (
    EFFECT_BLOCK,
    EFFECT_ESCALATE_PRIORITY,
    EFFECT_REQUIRE_APPROVAL,
    GUARDRAILS_KEY,
    evaluate_guardrails,
    load_guardrails,
)
from agents.narrator_agent import NarratorAgent
from api.guardrails import DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID, ensure_default_guardrails
from api.plugin_state import set_plugin_enabled

HEURISTIC_ONLY = {"llm_provider": "openai", "llm_openai_api_key": ""}


async def store_rules(config_service, *rules: dict) -> None:
    """Persist *rules* under the one ConfigService key the evaluator reads."""
    await config_service.set(GUARDRAILS_KEY, {"rules": list(rules)})


def rule(**overrides) -> dict:
    """A minimal, fully-unfiltered enabled rule, overridden per test."""
    base = {
        "id": "rule-1",
        "name": "Regla de prueba",
        "enabled": True,
        "action_types": [],
        "categories": [],
        "sam_account_names": [],
        "min_priority": None,
        "min_risk_score": None,
        "effect": EFFECT_BLOCK,
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# load_guardrails: live read, empty-by-default, tolerant of garbage
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_no_rules_configured_yields_an_empty_list(fake_config_service):
    assert await load_guardrails(fake_config_service) == []


@pytest.mark.asyncio
async def test_no_config_service_at_all_yields_an_empty_list():
    """Agents constructed without a config service (dev/tests) must not blow
    up -- they simply have no guardrails, same fallback as
    ``agents/plugin_lookup.resolve_enabled_plugins``."""
    assert await load_guardrails(None) == []


@pytest.mark.asyncio
async def test_rules_are_re_read_on_every_call_not_cached(fake_config_service):
    """The whole point of storing these in ConfigService: a rule created in
    the UI applies to the next action, with no restart (same philosophy as
    ``api/plugin_state.is_plugin_enabled``)."""
    assert await evaluate_guardrails(fake_config_service, action_type="notify") == []
    await store_rules(fake_config_service, rule())
    assert len(await evaluate_guardrails(fake_config_service, action_type="notify")) == 1
    await store_rules(fake_config_service)
    assert await evaluate_guardrails(fake_config_service, action_type="notify") == []


@pytest.mark.asyncio
async def test_a_garbled_stored_value_is_ignored_rather_than_fatal(fake_config_service):
    await fake_config_service.set(GUARDRAILS_KEY, {"rules": "not-a-list"})
    assert await load_guardrails(fake_config_service) == []
    await fake_config_service.set(GUARDRAILS_KEY, {"rules": [None, 7, "x", rule()]})
    assert len(await load_guardrails(fake_config_service)) == 1


# ---------------------------------------------------------------------------
# evaluate_guardrails: each filter dimension, independently
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_disabled_rule_never_matches(fake_config_service):
    """Regardless of how perfectly every other filter lines up."""
    await store_rules(
        fake_config_service,
        rule(
            enabled=False,
            action_types=["block_ip"],
            categories=["intrusion"],
            min_priority="low",
            min_risk_score=0,
        ),
    )
    matched = await evaluate_guardrails(
        fake_config_service,
        action_type="block_ip",
        category="intrusion",
        priority="critical",
        risk_score=100,
    )
    assert matched == []


@pytest.mark.asyncio
async def test_an_unfiltered_rule_matches_every_action(fake_config_service):
    await store_rules(fake_config_service, rule())
    for action_type in ("notify", "block_ip", "disable_user"):
        matched = await evaluate_guardrails(
            fake_config_service, action_type=action_type, category="anomaly", priority="low"
        )
        assert len(matched) == 1, action_type


@pytest.mark.asyncio
async def test_action_types_filter(fake_config_service):
    await store_rules(fake_config_service, rule(action_types=["disable_user", "block_ip"]))
    assert await evaluate_guardrails(fake_config_service, action_type="disable_user")
    assert await evaluate_guardrails(fake_config_service, action_type="block_ip")
    assert await evaluate_guardrails(fake_config_service, action_type="notify") == []


@pytest.mark.asyncio
async def test_categories_filter(fake_config_service):
    await store_rules(fake_config_service, rule(categories=["intrusion", "malware"]))
    assert await evaluate_guardrails(
        fake_config_service, action_type="notify", category="intrusion"
    )
    assert (
        await evaluate_guardrails(fake_config_service, action_type="notify", category="anomaly")
        == []
    )


@pytest.mark.asyncio
async def test_sam_account_names_filter_is_an_exact_case_insensitive_match(fake_config_service):
    """The account filter compares the action's own
    ``params["sam_account_name"]`` against the rule's list, casefolded on
    both sides -- so a rule written for "krbtgt" catches "KRBTGT" -- but it
    is EXACT, never a substring/prefix: a rule protecting "admin" must not
    veto an action aimed at "admin.jdoe" (nor at "sysadmin")."""
    await store_rules(fake_config_service, rule(sam_account_names=["admin", "KrbTgt"]))
    for matching in ("admin", "ADMIN", "Admin", "krbtgt", "KRBTGT", "  krbtgt  "):
        assert await evaluate_guardrails(
            fake_config_service, action_type="disable_user", sam_account_name=matching
        ), matching
    for other in ("admin.jdoe", "sysadmin", "administrator", "jdoe", "krbtgt2"):
        assert (
            await evaluate_guardrails(
                fake_config_service, action_type="disable_user", sam_account_name=other
            )
            == []
        ), other


@pytest.mark.asyncio
async def test_an_absent_sam_account_names_filter_matches_any_account(fake_config_service):
    """Consistent with ``action_types``/``categories``: a filter the rule
    does not carry always matches -- including when the rule key is missing
    from the stored dict entirely (a hand-edited or pre-feature value)."""
    await store_rules(fake_config_service, rule(sam_account_names=[]))
    for account in ("Administrator", "jdoe", None):
        assert await evaluate_guardrails(
            fake_config_service, action_type="disable_user", sam_account_name=account
        ), account

    legacy = rule()
    legacy.pop("sam_account_names")
    await store_rules(fake_config_service, legacy)
    assert await evaluate_guardrails(
        fake_config_service, action_type="disable_user", sam_account_name="Administrator"
    )


@pytest.mark.asyncio
async def test_a_sam_account_names_rule_does_not_match_an_action_without_that_param(
    fake_config_service,
):
    """Reading 3 of ``agents/guardrails.py``'s module docstring: a filter
    that cannot be evaluated is read as NO MATCH, never as a wildcard.

    A ``block_ip``/``isolate_host`` action carries no ``sam_account_name``
    at all, and neither does a ``disable_user`` whose planner failed to fill
    the field in. Treating that as a match would silently widen "block
    actions against krbtgt" into "block every action of this type".
    """
    await store_rules(fake_config_service, rule(sam_account_names=["krbtgt"]))
    assert await evaluate_guardrails(fake_config_service, action_type="block_ip") == []
    assert (
        await evaluate_guardrails(
            fake_config_service, action_type="disable_user", sam_account_name=None
        )
        == []
    )
    # A blank/whitespace-only param is "no account", not "the empty account".
    for blank in ("", "   "):
        assert (
            await evaluate_guardrails(
                fake_config_service, action_type="disable_user", sam_account_name=blank
            )
            == []
        ), repr(blank)


@pytest.mark.asyncio
async def test_action_types_and_sam_account_names_must_both_match(fake_config_service):
    """The account filter is ANDed with the existing ones, like every other
    filter -- it does not replace or short-circuit them."""
    await store_rules(
        fake_config_service,
        rule(action_types=["disable_user", "reset_password"], sam_account_names=["krbtgt"]),
    )
    assert await evaluate_guardrails(
        fake_config_service, action_type="reset_password", sam_account_name="KRBTGT"
    )
    # Right account, wrong action type.
    assert (
        await evaluate_guardrails(
            fake_config_service, action_type="isolate_host", sam_account_name="krbtgt"
        )
        == []
    )
    # Right action type, wrong account.
    assert (
        await evaluate_guardrails(
            fake_config_service, action_type="disable_user", sam_account_name="jdoe"
        )
        == []
    )


@pytest.mark.asyncio
async def test_min_priority_filter_is_this_level_or_higher(fake_config_service):
    """critical > high > medium > low -- see ``core/models.py``'s ``Priority``."""
    await store_rules(fake_config_service, rule(min_priority="high"))
    for allowed in ("high", "critical"):
        assert await evaluate_guardrails(
            fake_config_service, action_type="notify", priority=allowed
        ), allowed
    for denied in ("medium", "low"):
        assert (
            await evaluate_guardrails(fake_config_service, action_type="notify", priority=denied)
            == []
        ), denied


@pytest.mark.asyncio
async def test_min_risk_score_filter_is_inclusive(fake_config_service):
    await store_rules(fake_config_service, rule(min_risk_score=70))
    assert await evaluate_guardrails(fake_config_service, action_type="notify", risk_score=70)
    assert await evaluate_guardrails(fake_config_service, action_type="notify", risk_score=71)
    assert (
        await evaluate_guardrails(fake_config_service, action_type="notify", risk_score=69) == []
    )


@pytest.mark.asyncio
async def test_a_threshold_filter_cannot_be_satisfied_by_absent_context(fake_config_service):
    """An incident with no ``risk_score`` (the field is ``Optional[int]``)
    does not satisfy a ``min_risk_score`` filter -- a threshold is evaluated
    against what is actually known, never assumed."""
    await store_rules(fake_config_service, rule(min_risk_score=1))
    assert await evaluate_guardrails(fake_config_service, action_type="notify") == []

    await store_rules(fake_config_service, rule(min_priority="low"))
    assert await evaluate_guardrails(fake_config_service, action_type="notify") == []


@pytest.mark.asyncio
async def test_all_present_filters_must_match_together(fake_config_service):
    await store_rules(
        fake_config_service,
        rule(
            action_types=["disable_user"],
            categories=["brute_force"],
            min_priority="high",
            min_risk_score=80,
        ),
    )
    full_match = dict(
        action_type="disable_user", category="brute_force", priority="critical", risk_score=90
    )
    assert len(await evaluate_guardrails(fake_config_service, **full_match)) == 1

    # Breaking any single dimension drops the match.
    for broken in (
        {"action_type": "block_ip"},
        {"category": "anomaly"},
        {"priority": "medium"},
        {"risk_score": 79},
    ):
        attempt = dict(full_match)
        attempt.update(broken)
        assert await evaluate_guardrails(fake_config_service, **attempt) == [], broken


@pytest.mark.asyncio
async def test_effects_argument_narrows_the_returned_rules(fake_config_service):
    await store_rules(
        fake_config_service,
        rule(id="r-block", effect=EFFECT_BLOCK),
        rule(id="r-appr", effect=EFFECT_REQUIRE_APPROVAL),
    )
    blocking = await evaluate_guardrails(
        fake_config_service, action_type="notify", effects=(EFFECT_BLOCK,)
    )
    assert [r["id"] for r in blocking] == ["r-block"]
    assert len(await evaluate_guardrails(fake_config_service, action_type="notify")) == 2


@pytest.mark.asyncio
async def test_min_priority_is_the_target_not_a_filter_on_an_escalate_rule(fake_config_service):
    """An ``escalate_priority`` rule's ``min_priority`` is the priority to
    escalate TO, so it must NOT also gate the match: read as a filter, the
    effect would be dead code (a rule could only ever fire on an incident
    that is already at or above the level it wants to raise it to)."""
    await store_rules(
        fake_config_service, rule(effect=EFFECT_ESCALATE_PRIORITY, min_priority="critical")
    )
    matched = await evaluate_guardrails(
        fake_config_service, action_type="notify", priority="medium"
    )
    assert len(matched) == 1


# ---------------------------------------------------------------------------
# "require_approval" -- the NEW generalized mechanism (narrator)
# ---------------------------------------------------------------------------


async def narrate(fake_broker, fake_cache, registry, config_service, **incident_overrides) -> dict:
    agent = NarratorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        config_service=config_service,
        config=HEURISTIC_ONLY,
    )
    payload = {
        "id": "INC-GUARD-1",
        "alert_id": "ALERT-1",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "title": "[brute_force] Multiple authentication failures",
        "description": "d",
        "priority": "high",
        "category": "brute_force",
        "source_ip": "203.0.113.7",
        "agent_id": "042",
        "user_context": {"upn": "jdoe@example.com"},
    }
    payload.update(incident_overrides)
    result = await agent.process(payload)
    assert result is not None
    return result


@pytest.mark.asyncio
async def test_require_approval_rule_gates_a_non_destructive_automated_action(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """NOTIFY is NOT in ``DESTRUCTIVE_ACTIONS`` and the heuristic planner
    marks it ``automated=True, approval_required=False``, so today it starts
    ``"approved"``. A ``require_approval`` guardrail on it must force
    ``"pending_approval"`` -- proving the new configurable mechanism works on
    its own, independently of the pre-existing destructive-action floor.
    """
    await store_rules(
        fake_config_service,
        rule(id="r-notify", name="Notificaciones con revisión", action_types=["notify"],
             effect=EFFECT_REQUIRE_APPROVAL),
    )
    result = await narrate(
        fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
    )

    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}
    notify = by_type["notify"]
    # The plan really does say "run this unattended" -- otherwise the test
    # would pass vacuously.
    assert notify["action"]["automated"] is True
    assert notify["action"]["approval_required"] is False
    assert notify["status"] == "pending_approval"


@pytest.mark.asyncio
async def test_a_fired_rule_is_recorded_on_the_incident_for_the_detail_view(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """A guardrail that fires is recorded in ``incident.security_controls``
    (name + effect + the action types it touched), so the detail view can
    explain deterministically why the action is gated -- not the LLM's word.
    A wired-but-empty config leaves it empty."""
    await store_rules(
        fake_config_service,
        rule(id="r-notify", name="Notificaciones con revisión", action_types=["notify"],
             effect=EFFECT_REQUIRE_APPROVAL),
    )
    result = await narrate(
        fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
    )
    controls = result["security_controls"]
    assert len(controls) == 1
    assert controls[0]["name"] == "Notificaciones con revisión"
    assert controls[0]["effect"] == EFFECT_REQUIRE_APPROVAL
    assert "notify" in controls[0]["action_types"]


@pytest.mark.asyncio
async def test_require_approval_rule_that_does_not_match_leaves_the_action_approved(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """Same rule, scoped to a category this incident is not -- NOTIFY keeps
    its auto-approved status (the rule system is additive, not a blanket
    re-gate of everything)."""
    await store_rules(
        fake_config_service,
        rule(action_types=["notify"], categories=["malware"], effect=EFFECT_REQUIRE_APPROVAL),
    )
    result = await narrate(
        fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
    )
    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}
    assert by_type["notify"]["status"] == "approved"


@pytest.mark.asyncio
async def test_an_account_scoped_rule_is_evaluated_at_plan_time_too(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """The account filter is threaded into the NARRATOR's evaluation as well
    as the executor's, so a ``require_approval``/``escalate_priority`` rule
    written against a privileged account actually fires instead of silently
    never matching. The account comes from the planned action's own
    ``parameters["sam_account_name"]`` (``agents/narrator_planner.py`` derives
    it from the incident's UPN), matched case-insensitively.

    The NOTIFY action in the same plan carries no ``sam_account_name``, so it
    is left alone by this rule -- reading 3 of ``agents/guardrails.py``'s
    docstring, observed at the second enforcement point.
    """
    await store_rules(
        fake_config_service,
        rule(
            id="r-priv-approval",
            name="Revisión extra para cuentas privilegiadas",
            sam_account_names=["ADMINISTRATOR"],
            effect=EFFECT_REQUIRE_APPROVAL,
        ),
    )
    result = await narrate(
        fake_broker,
        fake_cache,
        fake_registry_with_wazuh_and_ad,
        fake_config_service,
        user_context={"upn": "administrator@example.com"},
    )

    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}
    disable = by_type["disable_user"]
    assert disable["action"]["parameters"]["sam_account_name"] == "administrator"
    assert disable["status"] == "pending_approval"
    # NOTIFY has no account param -> the account-scoped rule does not reach
    # it, so it keeps the auto-approved status the plan gave it.
    assert by_type["notify"]["status"] == "approved"


# ---------------------------------------------------------------------------
# "escalate_priority" (narrator, incident-level, before persistence)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_escalate_priority_rule_bumps_the_incident_before_it_is_persisted(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    await store_rules(
        fake_config_service,
        rule(name="Fuerza bruta siempre crítica", effect=EFFECT_ESCALATE_PRIORITY,
             min_priority="critical", categories=["brute_force"]),
    )
    result = await narrate(
        fake_broker,
        fake_cache,
        fake_registry_with_wazuh_and_ad,
        fake_config_service,
        priority="medium",
    )
    assert result["priority"] == "critical"
    # ...and the escalated value is what got written to Redis, not just what
    # the agent returned.
    stored = await fake_cache.get_json(f"incident:{result['id']}")
    assert stored["priority"] == "critical"


@pytest.mark.asyncio
async def test_escalate_priority_rule_never_downgrades(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    await store_rules(
        fake_config_service, rule(effect=EFFECT_ESCALATE_PRIORITY, min_priority="high")
    )
    result = await narrate(
        fake_broker,
        fake_cache,
        fake_registry_with_wazuh_and_ad,
        fake_config_service,
        priority="critical",
    )
    assert result["priority"] == "critical"


@pytest.mark.asyncio
async def test_escalate_rule_without_a_target_priority_is_skipped(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """An ``escalate_priority`` rule with no ``min_priority`` is meaningless
    (nothing to escalate to). The API refuses to create one; if one somehow
    exists in storage it is skipped rather than crashing the narrator."""
    await store_rules(
        fake_config_service, rule(effect=EFFECT_ESCALATE_PRIORITY, min_priority=None)
    )
    result = await narrate(
        fake_broker,
        fake_cache,
        fake_registry_with_wazuh_and_ad,
        fake_config_service,
        priority="low",
    )
    assert result["priority"] == "low"


# ---------------------------------------------------------------------------
# "block" -- the absolute veto at dispatch time (executor)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_block_rule_stops_an_already_approved_action_from_reaching_the_plugin(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """THE safety-critical property of this feature.

    The entry's status is ``"approved"`` going into dispatch -- i.e. a human
    has already clicked approve -- and the plugin is enabled. A matching
    ``"block"`` rule must still prevent execution, and the plugin's
    ``execute()`` must never be CALLED (asserted on the recording stub's
    ``calls`` list, not merely on the recorded result), the same
    refuse-before-any-network-call discipline ``plugins/wazuh/action.py``
    already applies to a missing parameter.
    """
    registry = {
        "dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)
    await store_rules(
        fake_config_service,
        rule(id="r-no-disable", name="Nunca deshabilitar cuentas",
             action_types=["disable_user"], effect=EFFECT_BLOCK),
    )

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=False,
        config_service=fake_config_service,
    )
    incident = {
        "id": "INC-BLOCK-1",
        "category": "brute_force",
        "priority": "critical",
        "risk_score": 95,
        "actions_executed": [
            {
                "action": {
                    "action_type": "disable_user",
                    "target": "jdoe@example.com",
                    "provider_id": "dirplug",
                    "parameters": {"sam_account_name": "jdoe"},
                },
                "status": "approved",
                "approved_by": "operator",
            }
        ],
    }

    result = await agent.process(incident)

    # 1. The plugin was never invoked at all.
    assert registry["dirplug"].module.action.calls == []
    # 2. The entry records the refusal, naming the guardrail.
    entry = result["actions_executed"][0]
    assert entry["status"] == "failed"
    assert "blocked by guardrail" in entry["error"]
    assert "Nunca deshabilitar cuentas" in entry["error"]
    assert "blocked by guardrail" in entry["result_message"]
    # 3. The refusal is persisted, so the UI shows why nothing happened.
    stored = await fake_cache.get_json("incident:INC-BLOCK-1")
    assert stored["actions_executed"][0]["status"] == "failed"


@pytest.mark.asyncio
async def test_the_default_privileged_accounts_rule_blocks_an_approved_disable_user(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """End to end, against the REAL rule production seeds (not a hand-rolled
    copy of it): ``api.guardrails.ensure_default_guardrails``.

    ``sam_account_name`` is ``"Administrator"`` -- mixed case, deliberately,
    since the seeded rule stores lowercase names -- and the entry carries
    ``approved_by``, i.e. a human already clicked approve. The plugin's
    ``execute()`` must still never be called: a hard block is a safety rail
    an operator must not be able to override by approving anyway.
    """
    registry = {
        "dirplug": make_loaded_plugin(
            "dirplug", types=["action"], action_types=["disable_user", "reset_password"]
        )
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)
    seeded = await ensure_default_guardrails(fake_config_service)
    assert seeded["id"] == DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=False,
        config_service=fake_config_service,
    )
    incident = {
        "id": "INC-PRIV-1",
        "category": "unauthorized_access",
        "priority": "critical",
        "risk_score": 99,
        "actions_executed": [
            {
                "action": {
                    "action_type": "disable_user",
                    "target": "Administrator@example.com",
                    "provider_id": "dirplug",
                    "parameters": {"sam_account_name": "Administrator"},
                },
                "status": "approved",
                "approved_by": "operator",
                "approved_at": "2026-11-05T12:00:00+00:00",
            }
        ],
    }

    result = await agent.process(incident)

    assert registry["dirplug"].module.action.calls == []
    entry = result["actions_executed"][0]
    assert entry["status"] == "failed"
    assert "blocked by guardrail" in entry["error"]
    assert "No tocar cuentas privilegiadas" in entry["error"]
    stored = await fake_cache.get_json("incident:INC-PRIV-1")
    assert stored["actions_executed"][0]["status"] == "failed"


@pytest.mark.asyncio
async def test_the_default_privileged_accounts_rule_leaves_an_ordinary_account_alone(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """The counterpart of the test above: the seeded rule is account-SCOPED,
    so a password reset on a normal user still dispatches (it is gated by
    the DESTRUCTIVE_ACTIONS approval floor, not vetoed)."""
    registry = {
        "dirplug": make_loaded_plugin(
            "dirplug", types=["action"], action_types=["disable_user", "reset_password"]
        )
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)
    await ensure_default_guardrails(fake_config_service)

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {
            "id": "INC-PRIV-2",
            "actions_executed": [
                {
                    "action": {
                        "action_type": "reset_password",
                        "provider_id": "dirplug",
                        "parameters": {"sam_account_name": "jdoe"},
                    },
                    "status": "approved",
                }
            ],
        }
    )
    assert len(registry["dirplug"].module.action.calls) == 1
    assert result["actions_executed"][0]["status"] == "simulated"


@pytest.mark.asyncio
async def test_an_account_scoped_block_also_applies_to_the_single_action_payload_mode(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """The account comes off the ACTION spec, not the incident body, so --
    unlike a category/priority/risk_score filter -- an account-scoped rule is
    fully evaluable in single-action mode too (and the ``params`` spelling
    works as well as ``parameters``, via ``_build_params``)."""
    registry = {
        "dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["reset_password"])
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)
    await ensure_default_guardrails(fake_config_service)

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {
            "action": {
                "provider_id": "dirplug",
                "type": "reset_password",
                "params": {"sam_account_name": "KRBTGT"},
            }
        }
    )
    assert result["ok"] is False
    assert "No tocar cuentas privilegiadas" in result["error"]
    assert registry["dirplug"].module.action.calls == []


@pytest.mark.asyncio
async def test_block_check_fails_closed_when_the_rule_store_cannot_be_read(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """Fix round 2 (reviewer finding 2): ``evaluate_guardrails`` fails OPEN
    on a ``config_service.get`` error (defensible for require_approval/
    escalate_priority), but the executor's ``"block"`` check must NOT --
    a transient read failure must never be read as "no block rule matched"
    and let an already-approved destructive action through. Same
    ``calls == []`` assertion as the test above, but here there are zero
    rules stored at all; the failure is the read itself, not a match.
    """
    registry = {
        "dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)

    real_get = fake_config_service.get

    async def _raising_get(key, default=None):
        if key == GUARDRAILS_KEY:
            raise RuntimeError("simulated config-store read failure")
        return await real_get(key, default)

    fake_config_service.get = _raising_get

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=False,
        config_service=fake_config_service,
    )
    incident = {
        "id": "INC-BLOCK-READ-FAIL",
        "category": "brute_force",
        "priority": "critical",
        "risk_score": 95,
        "actions_executed": [
            {
                "action": {
                    "action_type": "disable_user",
                    "target": "jdoe@example.com",
                    "provider_id": "dirplug",
                    "parameters": {"sam_account_name": "jdoe"},
                },
                "status": "approved",
                "approved_by": "operator",
            }
        ],
    }

    result = await agent.process(incident)

    # The plugin must never be invoked -- fail CLOSED, not open.
    assert registry["dirplug"].module.action.calls == []
    entry = result["actions_executed"][0]
    assert entry["status"] == "failed"
    stored = await fake_cache.get_json("incident:INC-BLOCK-READ-FAIL")
    assert stored["actions_executed"][0]["status"] == "failed"


@pytest.mark.asyncio
async def test_block_rule_scoped_to_another_action_type_does_not_stop_dispatch(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    registry = {
        "dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])
    }
    await set_plugin_enabled(fake_config_service, "dirplug", True)
    await store_rules(
        fake_config_service, rule(action_types=["block_ip"], effect=EFFECT_BLOCK)
    )

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {
            "id": "INC-BLOCK-2",
            "actions_executed": [
                {
                    "action": {
                        "action_type": "disable_user",
                        "provider_id": "dirplug",
                        "parameters": {"sam_account_name": "jdoe"},
                    },
                    "status": "approved",
                }
            ],
        }
    )
    assert len(registry["dirplug"].module.action.calls) == 1
    assert result["actions_executed"][0]["status"] == "simulated"


@pytest.mark.asyncio
async def test_block_rule_uses_the_incident_context_threaded_from_the_caller(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """``_dispatch_action_spec`` only ever saw the action spec; the incident's
    category/priority/risk_score are threaded in from whole-incident mode so
    a context-filtered block rule can actually be evaluated there."""
    registry = {
        "blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])
    }
    await set_plugin_enabled(fake_config_service, "blocker", True)
    await store_rules(
        fake_config_service,
        rule(name="Sin bloqueos en incidentes de bajo riesgo", min_risk_score=90,
             effect=EFFECT_BLOCK),
    )

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    entry = {
        "action": {"action_type": "block_ip", "provider_id": "blocker",
                   "parameters": {"ip": "203.0.113.7"}},
        "status": "approved",
    }

    low = await agent.process(
        {"id": "INC-CTX-LOW", "risk_score": 10, "actions_executed": [dict(entry)]}
    )
    assert low["actions_executed"][0]["status"] == "simulated"
    assert len(registry["blocker"].module.action.calls) == 1

    high = await agent.process(
        {"id": "INC-CTX-HIGH", "risk_score": 95, "actions_executed": [dict(entry)]}
    )
    assert high["actions_executed"][0]["status"] == "failed"
    assert "blocked by guardrail" in high["actions_executed"][0]["error"]
    # Still exactly one call: the second dispatch never reached the plugin.
    assert len(registry["blocker"].module.action.calls) == 1


@pytest.mark.asyncio
async def test_block_rule_also_applies_to_the_single_action_payload_mode(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    registry = {
        "blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])
    }
    await set_plugin_enabled(fake_config_service, "blocker", True)
    await store_rules(fake_config_service, rule(name="Veto total", effect=EFFECT_BLOCK))

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {"action": {"provider_id": "blocker", "type": "block_ip",
                    "parameters": {"ip": "203.0.113.7"}}}
    )
    assert result["ok"] is False
    assert "blocked by guardrail: Veto total" in result["error"]
    assert registry["blocker"].module.action.calls == []


@pytest.mark.asyncio
async def test_a_disabled_block_rule_does_not_stop_dispatch(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """The only way to get past a block rule: disable (or edit) the rule
    itself -- which is exactly what the guardrails UI's toggle does."""
    registry = {
        "blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])
    }
    await set_plugin_enabled(fake_config_service, "blocker", True)
    await store_rules(fake_config_service, rule(enabled=False, effect=EFFECT_BLOCK))

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process({"action": {"provider_id": "blocker", "type": "block_ip"}})
    assert result["status"] == "simulated"
    assert len(registry["blocker"].module.action.calls) == 1


# ---------------------------------------------------------------------------
# No guardrails configured: behaviour must be IDENTICAL to before the feature
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_with_zero_rules_the_destructive_backstop_is_the_only_gate(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad, fake_config_service
):
    """A config service is wired but holds no guardrails (the production
    default until an operator creates one): NOTIFY is still auto-approved,
    the destructive actions are still gated, and the priority is untouched.
    """
    result = await narrate(
        fake_broker,
        fake_cache,
        fake_registry_with_wazuh_and_ad,
        fake_config_service,
        priority="critical",
    )
    by_type = {a["action"]["action_type"]: a for a in result["actions_executed"]}
    assert by_type["notify"]["status"] == "approved"
    assert by_type["block_ip"]["status"] == "pending_approval"
    assert by_type["disable_user"]["status"] == "pending_approval"
    assert result["priority"] == "critical"


@pytest.mark.asyncio
async def test_with_zero_rules_dispatch_is_unchanged(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    registry = {
        "blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])
    }
    await set_plugin_enabled(fake_config_service, "blocker", True)

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {"action": {"provider_id": "blocker", "type": "block_ip",
                    "parameters": {"ip": "1.2.3.4"}}}
    )
    assert result["status"] == "simulated"
    assert result["ok"] is True
    assert len(registry["blocker"].module.action.calls) == 1
