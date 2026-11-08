"""After the executor runs the approved actions, the incident record says
what happened: an execution log, a fresh ``updated_at`` and a status that
the actions actually justify (dry runs contain nothing)."""

from __future__ import annotations

import asyncio

import pytest

from agents.executor_agent import ExecutorAgent, incident_status_after


def _entry(action_type: str, status: str, provider: str = "ad", **extra) -> dict:
    return {
        "action": {"action_type": action_type, "target": "x", "provider_id": provider, "parameters": {}},
        "status": status,
        **extra,
    }


@pytest.mark.parametrize(
    "entries, current, expected",
    [
        ([_entry("notify", "success")], "in_progress", "in_progress"),            # a notification contains nothing
        ([_entry("isolate_host", "simulated")], "in_progress", "in_progress"),   # dry run: nothing happened to the host
        ([_entry("isolate_host", "success")], "in_progress", "contained"),
        ([_entry("isolate_host", "success"), _entry("block_ip", "pending_approval")], "in_progress", "in_progress"),
        ([_entry("isolate_host", "success"), _entry("block_ip", "approved")], "in_progress", "in_progress"),
        ([_entry("disable_user", "failed")], "in_progress", "in_progress"),
        ([_entry("isolate_host", "success")], "closed", "closed"),               # a human's final word stands
        ([_entry("isolate_host", "success")], "resolved", "resolved"),
        ([], None, "in_progress"),
    ],
)
def test_status_follows_what_really_ran(entries, current, expected):
    assert incident_status_after(entries, current) == expected


@pytest.mark.asyncio
async def test_executor_writes_log_timestamp_and_status(fake_broker, fake_cache, fake_registry_with_wazuh_and_ad):
    agent = ExecutorAgent(broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad, dry_run=True)
    incident = {
        "id": "INC-EXEC-9",
        "status": "in_progress",
        "updated_at": "2026-11-07T00:00:00+00:00",
        "actions_executed": [
            _entry("notify", "failed", provider=None, error="no provider"),
            _entry("isolate_host", "approved", provider="wazuh", approved_by="soc"),
        ],
    }
    result = await agent.process(incident)

    assert result["actions_executed"][1]["status"] == "simulated"
    assert result["status"] == "in_progress"                 # simulated: the host was not isolated
    assert result["updated_at"] > "2026-11-07T00:00:00+00:00"
    log = result["execution_log"]
    assert len(log) == 1 and log[0]["event"] == "action_executed"
    assert log[0]["action_type"] == "isolate_host" and log[0]["provider_id"] == "wazuh"
    assert log[0]["status"] == "simulated" and log[0]["approved_by"] == "soc"
    assert "dry run" in log[0]["message"]
    stored = await fake_cache.get_json("incident:INC-EXEC-9")
    assert stored["execution_log"] == log and stored["status"] == "in_progress"


def test_detail_carries_the_same_pending_flag_as_the_list(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-D1", {
        "id": "INC-D1", "created_at": "2026-11-07T10:00:00+00:00", "status": "in_progress", "title": "t",
        "actions_executed": [_entry("block_ip", "pending_approval", provider="wazuh")],
    }))
    assert api_test_client.get("/incidents/INC-D1").json()["has_pending_approval"] is True
    asyncio.run(fake_cache.set_json("incident:INC-D2", {
        "id": "INC-D2", "created_at": "2026-11-07T10:00:00+00:00", "status": "in_progress", "title": "t",
        "actions_executed": [_entry("block_ip", "simulated", provider="wazuh")],
    }))
    assert api_test_client.get("/incidents/INC-D2").json()["has_pending_approval"] is False
