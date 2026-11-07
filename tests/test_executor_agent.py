"""Tests for ExecutorAgent -- dispatches by plugin id (provider_id) instead
of a hardcoded per-action-type HandlerContext. See task-5-brief.md, Step 5.

Also covers the cross-task fix round's "whole incident" payload mode (see
``agents/executor_agent.py``'s module docstring, finding 2 of Task 8's
static review): ``api/main.py``'s ``approve_action`` route republishes the
entire incident dict, not a single-action message, after flipping approved
entries' status to ``"approved"``.
"""

from __future__ import annotations

import pytest

from agents.executor_agent import ExecutorAgent
from api.plugin_state import set_plugin_enabled


@pytest.mark.asyncio
async def test_executor_dispatches_to_plugin_by_provider_id(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        dry_run=True,
    )
    executed = await agent.process(
        {"action": {"provider_id": "ad", "type": "disable_user", "target": "jdoe"}}
    )
    assert executed["ok"] is True
    assert executed["dry_run"] is True


@pytest.mark.asyncio
async def test_executor_whole_incident_mode_dispatches_approved_actions_and_persists(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    """The whole-incident mode (no "action" key, an "actions_executed" list
    instead) must dispatch only the "approved" entries, update their status,
    and persist the updated incident back to Redis under the same key
    convention ``agents/narrator_agent.py`` uses.
    """
    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        dry_run=True,
    )
    incident = {
        "id": "INC-EXEC-1",
        "actions_executed": [
            {
                "action": {
                    "action_type": "disable_user",
                    "target": "jdoe@example.com",
                    "provider_id": "ad",
                    "parameters": {"sam_account_name": "jdoe"},
                },
                "status": "approved",
            },
        ],
    }

    result = await agent.process(incident)

    # dry_run=True -> "simulated", NOT "success" (finding C4): "success"
    # would make a dry run indistinguishable from a real containment in the
    # incident record. This assertion previously expected "success" -- that
    # was the bug, so it was updated rather than relaxed.
    assert result["actions_executed"][0]["status"] == "simulated"
    assert result["actions_executed"][0]["executed_at"] is not None

    stored = await fake_cache.get_json("incident:INC-EXEC-1")
    assert stored == result
    assert stored["actions_executed"][0]["status"] == "simulated"


@pytest.mark.asyncio
async def test_executor_whole_incident_mode_skips_already_decided_entries(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    """Idempotency guarantee: an entry that is already "success" (from a
    previous pass) must be left completely untouched, not re-executed --
    this is what makes re-queuing the same incident safe. A "pending_approval"
    entry (never approved) must also be left alone.
    """
    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=fake_registry_with_wazuh_and_ad,
        dry_run=True,
    )
    already_done = {
        "action": {
            "action_type": "disable_user",
            "target": "alice@example.com",
            "provider_id": "ad",
            "parameters": {"sam_account_name": "alice"},
        },
        "status": "success",
        "executed_at": "2026-01-01T00:00:00+00:00",
        "result_message": "already ran",
    }
    still_pending = {
        "action": {
            "action_type": "block_ip",
            "target": "203.0.113.7",
            "provider_id": "wazuh",
        },
        "status": "pending_approval",
    }
    newly_approved = {
        "action": {
            "action_type": "disable_user",
            "target": "bob@example.com",
            "provider_id": "ad",
            "parameters": {"sam_account_name": "bob"},
        },
        "status": "approved",
    }
    incident = {
        "id": "INC-EXEC-2",
        "actions_executed": [already_done, still_pending, newly_approved],
    }

    result = await agent.process(incident)

    # Already-decided / not-yet-approved entries are byte-for-byte untouched.
    assert result["actions_executed"][0] == already_done
    assert result["actions_executed"][1] == still_pending
    # Only the newly approved entry was dispatched and promoted (to
    # "simulated" under dry_run -- see finding C4).
    assert result["actions_executed"][2]["status"] == "simulated"
    assert result["actions_executed"][2]["executed_at"] is not None


# ---------------------------------------------------------------------------
# C2: live enabled-state + config resolution on every dispatch
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_disabled_action_plugin_is_never_dispatched_to(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """The marketplace's disable toggle must have a real runtime effect: the
    plugin's ``execute`` must not be CALLED, and the entry must be recorded
    as failed with a reason that says it is disabled (not "unknown plugin",
    which would send an operator looking for the wrong problem).
    """
    registry = {"blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])}
    await set_plugin_enabled(fake_config_service, "blocker", False)

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    result = await agent.process(
        {"action": {"provider_id": "blocker", "type": "block_ip", "parameters": {"ip": "1.2.3.4"}}}
    )

    assert result["ok"] is False
    assert "disabled" in result["error"]
    assert registry["blocker"].module.action.calls == []


@pytest.mark.asyncio
async def test_enabled_state_is_re_checked_on_every_dispatch(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    registry = {"blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])}
    await set_plugin_enabled(fake_config_service, "blocker", True)

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    spec = {"action": {"provider_id": "blocker", "type": "block_ip", "parameters": {"ip": "1.2.3.4"}}}

    assert (await agent.process(spec))["ok"] is True
    await set_plugin_enabled(fake_config_service, "blocker", False)
    assert (await agent.process(spec))["ok"] is False
    assert len(registry["blocker"].module.action.calls) == 1


@pytest.mark.asyncio
async def test_operator_override_is_pushed_into_the_action_plugin(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """``reconfigure`` is handed the operator's RAW stored override only --
    NOT merged with manifest defaults.

    Regression guard (re-review of finding C2's fix): ``verify_ssl``'s
    manifest default (``False``) is never overridden here, so it must NOT
    appear in what reaches ``reconfigure`` at all -- a merged view
    (``api.plugin_state.effective_config``) would have included it.
    """
    schema = {
        "type": "object",
        "properties": {
            "url": {"type": "string", "default": ""},
            "verify_ssl": {"type": "boolean", "default": False},
        },
    }
    registry = {
        "blocker": make_loaded_plugin(
            "blocker", types=["action"], action_types=["block_ip"], config_schema=schema
        )
    }
    await set_plugin_enabled(fake_config_service, "blocker", True)
    await fake_config_service.set("plugin_config:blocker", {"url": "https://manager.example"})

    agent = ExecutorAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        dry_run=True,
        config_service=fake_config_service,
    )
    await agent.process(
        {"action": {"provider_id": "blocker", "type": "block_ip", "parameters": {"ip": "1.2.3.4"}}}
    )

    assert registry["blocker"].module.action.configs == [{"url": "https://manager.example"}]


@pytest.mark.asyncio
async def test_unknown_provider_is_reported_distinctly_from_disabled(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    agent = ExecutorAgent(
        broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad
    )
    result = await agent.process({"action": {"provider_id": "nope", "type": "block_ip"}})
    assert result["ok"] is False
    assert "no action plugin registered" in result["error"]

    result = await agent.process({"action": {"type": "block_ip"}})
    assert result["ok"] is False
    assert "no provider_id" in result["error"]


# ---------------------------------------------------------------------------
# C4 / I2: status mapping and result-message normalization
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_real_execution_maps_to_success_and_failed(
    fake_broker, fake_cache, make_loaded_plugin
):
    """"success"/"failed" are reserved for a real (non-dry-run) attempt."""
    registry = {
        "ok": make_loaded_plugin("ok", types=["action"], action_types=["block_ip"]),
        "bad": make_loaded_plugin("bad", types=["action"], action_types=["isolate_host"]),
    }
    registry["ok"].module.action.result = {"status": "executed", "accepted": True, "command": "firewall-drop", "agents_list": "000", "status_code": 200}
    registry["bad"].module.action.result = {"status": "failed", "accepted": False, "command": "isolate", "agents_list": "042", "error": "boom"}

    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=False)
    incident = {
        "id": "INC-EXEC-3",
        "actions_executed": [
            {"action": {"action_type": "block_ip", "provider_id": "ok"}, "status": "approved"},
            {"action": {"action_type": "isolate_host", "provider_id": "bad"}, "status": "approved"},
        ],
    }
    result = await agent.process(incident)

    entries = result["actions_executed"]
    assert entries[0]["status"] == "success"
    assert entries[1]["status"] == "failed"

    # I2: a Wazuh-shaped envelope carries no "message", which used to leave
    # result_message null on every Wazuh action.
    assert "firewall-drop" in entries[0]["result_message"]
    assert "accepted" in entries[0]["result_message"]
    assert "HTTP 200" in entries[0]["result_message"]
    assert "boom" in entries[1]["result_message"]


@pytest.mark.asyncio
async def test_ad_shaped_message_is_used_verbatim(fake_broker, fake_cache, make_loaded_plugin):
    registry = {"dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])}
    registry["dirplug"].module.action.result = {
        "status": "failed", "ok": False, "action": "disable_user",
        "target_sam": "ghost", "target_dn": None, "message": "user not found",
    }

    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=False)
    result = await agent.process(
        {"action": {"provider_id": "dirplug", "type": "disable_user", "parameters": {"sam_account_name": "ghost"}}}
    )
    assert result["result_message"] == "user not found"


@pytest.mark.asyncio
async def test_dry_run_result_message_says_so(fake_broker, fake_cache, make_loaded_plugin):
    registry = {"blocker": make_loaded_plugin("blocker", types=["action"], action_types=["block_ip"])}

    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=True)
    result = await agent.process({"action": {"provider_id": "blocker", "type": "block_ip"}})
    assert result["status"] == "simulated"
    assert "dry run" in result["result_message"]


# ---------------------------------------------------------------------------
# I3: approve -> executor lost-update race
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_whole_incident_mode_acts_on_freshly_read_redis_state(
    fake_broker, fake_cache, make_loaded_plugin
):
    """The queued payload says WHICH incident; the state acted on is read
    from Redis right before acting (finding I3). Here the queued body still
    shows an action as pending while Redis already has it approved (a second,
    overlapping approval) -- the fresh state must win, and the write-back
    must not resurrect the stale body.
    """
    registry = {"dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])}
    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=True)

    action = {"action_type": "disable_user", "provider_id": "dirplug",
              "parameters": {"sam_account_name": "jdoe"}}
    stale_payload = {
        "id": "INC-RACE-1",
        "status": "open",
        "actions_executed": [{"action": action, "status": "pending_approval"}],
    }
    fresh_state = {
        "id": "INC-RACE-1",
        "status": "in_progress",
        "closure_reason": "written by a later request",
        "actions_executed": [{"action": action, "status": "approved"}],
    }
    await fake_cache.set_json("incident:INC-RACE-1", fresh_state)

    result = await agent.process(stale_payload)

    assert result["actions_executed"][0]["status"] == "simulated"
    # Fields only the fresh state had must survive the write-back.
    assert result["closure_reason"] == "written by a later request"
    assert result["status"] == "in_progress"
    stored = await fake_cache.get_json("incident:INC-RACE-1")
    assert stored == result


@pytest.mark.asyncio
async def test_whole_incident_mode_falls_back_to_the_payload_when_redis_is_empty(
    fake_broker, fake_cache, make_loaded_plugin
):
    """An expired/missing Redis record must not silently drop the approval."""
    registry = {"dirplug": make_loaded_plugin("dirplug", types=["action"], action_types=["disable_user"])}
    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=True)

    result = await agent.process({
        "id": "INC-GONE-1",
        "actions_executed": [{
            "action": {"action_type": "disable_user", "provider_id": "dirplug",
                       "parameters": {"sam_account_name": "jdoe"}},
            "status": "approved",
        }],
    })
    assert result["actions_executed"][0]["status"] == "simulated"


@pytest.mark.asyncio
async def test_plugins_receive_a_bounded_incident_context(fake_broker, fake_cache, make_loaded_plugin):
    """Every dispatch hands the plugin an ``incident`` summary next to
    ``action_type``/``params`` (plugins/base.py): title, priority, planned
    actions and how many await approval -- what a notification needs --
    and nothing else (no enrichment payloads, no credentials)."""
    registry = {"pager": make_loaded_plugin("pager", types=["action"], action_types=["notify"])}
    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=registry, dry_run=True)
    incident = {
        "id": "INC-CTX-1", "title": "Something", "priority": "high", "category": "intrusion",
        "status": "in_progress", "risk_score": 80, "narrative": "narrative text",
        "enrichment": {"secret": "must-not-travel"},
        "response_plan": {"actions": [
            {"action_type": "notify", "target": "soc@x", "automated": True, "approval_required": False},
            {"action_type": "block_ip", "target": "1.2.3.4", "automated": False, "approval_required": True},
        ]},
        "actions_executed": [
            {"action": {"provider_id": "pager", "action_type": "notify", "target": "soc@x"}, "status": "approved"},
            {"action": {"provider_id": "wazuh", "action_type": "block_ip", "target": "1.2.3.4"}, "status": "pending_approval"},
        ],
    }
    await fake_cache.set_json("incident:INC-CTX-1", incident)
    await agent.process(incident)

    calls = registry["pager"].module.action.calls
    assert len(calls) == 1
    action_dict, dry_run = calls[0]
    assert action_dict["action_type"] == "notify"
    ctx = action_dict["incident"]
    assert ctx["id"] == "INC-CTX-1" and ctx["priority"] == "high" and ctx["narrative"] == "narrative text"
    assert ctx["pending_approval"] == 1
    assert [a["action_type"] for a in ctx["actions"]] == ["notify", "block_ip"]
    assert "enrichment" not in ctx
