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

    assert result["actions_executed"][0]["status"] == "success"
    assert result["actions_executed"][0]["executed_at"] is not None

    stored = await fake_cache.get_json("incident:INC-EXEC-1")
    assert stored == result
    assert stored["actions_executed"][0]["status"] == "success"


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
    # Only the newly approved entry was dispatched and promoted.
    assert result["actions_executed"][2]["status"] == "success"
    assert result["actions_executed"][2]["executed_at"] is not None
