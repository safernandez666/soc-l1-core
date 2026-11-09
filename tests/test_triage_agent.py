"""Smoke test for the ported TriageAgent -- not part of the brief's required
tests, added because Step 7 ("port + run the full suite") otherwise leaves
triage_agent.py/triage_scorer.py completely unexercised by anything."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.triage_agent import TriageAgent


@pytest.mark.asyncio
async def test_triage_agent_creates_incident_from_alert(fake_broker, fake_cache):
    agent = TriageAgent(broker=fake_broker, cache=fake_cache)
    alert_payload = {
        "id": "ALERT-1",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": "042",
        "agent_name": "web01",
        "rule_id": "5710",
        "rule_description": "Multiple authentication failures (brute force)",
        "rule_level": 10,
        "source_ip": "203.0.113.7",
        "user": "jdoe",
        "mitre_techniques": ["T1110"],
    }

    result = await agent.process(alert_payload)

    assert result is not None
    assert result["id"].startswith("INC-")
    assert result["alert_id"] == "ALERT-1"
    assert result["category"] == "brute_force"
    assert result["priority"] in ("low", "medium", "high", "critical")
    assert result["risk_score"] is not None
    assert fake_cache.store[f"incident:{result['id']}"]


@pytest.mark.asyncio
async def test_triage_agent_drops_duplicate_alert(fake_broker, fake_cache):
    agent = TriageAgent(broker=fake_broker, cache=fake_cache)
    alert_payload = {
        "id": "ALERT-2",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": "042",
        "agent_name": "web01",
        "rule_id": "5710",
        "rule_description": "Multiple authentication failures",
        "rule_level": 10,
        "source_ip": "203.0.113.7",
    }

    first = await agent.process(alert_payload)
    assert first is not None

    duplicate_payload = dict(alert_payload, id="ALERT-3")
    second = await agent.process(duplicate_payload)
    assert second is None


@pytest.mark.asyncio
async def test_triage_dedups_by_agent_when_alert_has_no_source_ip(fake_broker, fake_cache):
    # Brute-force aggregates (e.g. Windows/SMB) can arrive without an attacker
    # IP; they must still collapse into one incident via the agent_id fallback.
    agent = TriageAgent(broker=fake_broker, cache=fake_cache)
    base = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "agent_id": "DC01", "agent_name": "DC01",
        "rule_id": "60204", "rule_description": "Multiple logon failures",
        "rule_level": 10, "source_ip": None,
    }
    first = await agent.process(dict(base, id="NO-IP-1"))
    assert first is not None
    second = await agent.process(dict(base, id="NO-IP-2"))
    assert second is None  # deduped on agent_id + rule_id


@pytest.mark.asyncio
async def test_triage_agent_fallback_does_not_collapse_different_agents(fake_broker, fake_cache):
    agent = TriageAgent(broker=fake_broker, cache=fake_cache)
    base = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "rule_id": "60204", "rule_description": "Multiple logon failures",
        "rule_level": 10, "source_ip": None,
    }
    a = await agent.process(dict(base, id="A", agent_id="DC01", agent_name="DC01"))
    b = await agent.process(dict(base, id="B", agent_id="DC02", agent_name="DC02"))
    assert a is not None and b is not None  # different host -> distinct incidents
