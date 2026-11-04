"""Tests for EnrichmentAgent -- calls every enabled enricher plugin, not a
hardcoded list of vendor clients. See task-5-brief.md, Step 1."""

from __future__ import annotations

import pytest

from agents.enrichment_agent import EnrichmentAgent


@pytest.mark.asyncio
async def test_enrichment_agent_calls_all_enabled_enricher_plugins(
    fake_broker, fake_cache, fake_registry_with_wazuh_and_ad
):
    agent = EnrichmentAgent(
        broker=fake_broker, cache=fake_cache, registry=fake_registry_with_wazuh_and_ad
    )
    result = await agent.process({"id": "INC-1", "user": "jdoe"})
    assert "wazuh" in result["enrichment_sources"]
    assert "ad" in result["enrichment_sources"]
