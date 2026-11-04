"""Tests for ExecutorAgent -- dispatches by plugin id (provider_id) instead
of a hardcoded per-action-type HandlerContext. See task-5-brief.md, Step 5."""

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
