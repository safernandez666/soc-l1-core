"""Operator-editable scoring settings (``core.scoring_settings``): the
business-hours window, timezone and off-hours weight, live from
``runtime_config`` and applied by the triage scorer / agent.
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from agents.triage_agent import TriageAgent
from agents.triage_scorer import RiskScorer
from core.models import Alert
from core.scoring_settings import (
    DEFAULTS,
    SCORING_SETTINGS_KEY,
    load_scoring_settings,
    normalize_scoring_settings,
)


# --------------------------------------------------------------------------- #
# normalize (validation on write)
# --------------------------------------------------------------------------- #
def test_normalize_accepts_a_full_valid_payload():
    out = normalize_scoring_settings(
        {"business_hours_start": 9, "business_hours_end": 17, "timezone": "America/Argentina/Cordoba", "off_hours_bonus": 15}
    )
    assert out == {"business_hours_start": 9, "business_hours_end": 17, "timezone": "America/Argentina/Cordoba", "off_hours_bonus": 15}


def test_normalize_fills_missing_fields_from_base():
    out = normalize_scoring_settings({"off_hours_bonus": 20}, base=DEFAULTS)
    assert out["off_hours_bonus"] == 20
    assert out["business_hours_start"] == DEFAULTS["business_hours_start"]
    assert out["timezone"] == DEFAULTS["timezone"]


def test_normalize_rejects_unknown_timezone():
    with pytest.raises(ValueError):
        normalize_scoring_settings({"timezone": "Mars/Phobos"})


def test_normalize_rejects_start_not_before_end():
    with pytest.raises(ValueError):
        normalize_scoring_settings({"business_hours_start": 18, "business_hours_end": 8})


def test_normalize_rejects_out_of_range_hours_and_bonus():
    with pytest.raises(ValueError):
        normalize_scoring_settings({"business_hours_start": 25})
    with pytest.raises(ValueError):
        normalize_scoring_settings({"off_hours_bonus": 999})
    with pytest.raises(ValueError):
        normalize_scoring_settings({"off_hours_bonus": -5})


# --------------------------------------------------------------------------- #
# load (never raises; env fallback)
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_load_without_config_service_returns_defaults():
    assert await load_scoring_settings(None) == DEFAULTS


@pytest.mark.asyncio
async def test_load_falls_back_to_base_when_nothing_stored(fake_config_service):
    base = {"business_hours_start": 7, "business_hours_end": 19, "timezone": "Europe/Madrid", "off_hours_bonus": 12}
    assert await load_scoring_settings(fake_config_service, base=base) == base


@pytest.mark.asyncio
async def test_load_applies_stored_override(fake_config_service):
    fake_config_service.store[SCORING_SETTINGS_KEY] = {"business_hours_start": 10, "business_hours_end": 16, "timezone": "UTC", "off_hours_bonus": 25}
    out = await load_scoring_settings(fake_config_service)
    assert out["business_hours_start"] == 10 and out["off_hours_bonus"] == 25


@pytest.mark.asyncio
async def test_load_ignores_a_corrupt_stored_row(fake_config_service):
    # start >= end is invalid; load must fall back, not raise/wedge triage.
    fake_config_service.store[SCORING_SETTINGS_KEY] = {"business_hours_start": 20, "business_hours_end": 6}
    assert await load_scoring_settings(fake_config_service) == DEFAULTS


# --------------------------------------------------------------------------- #
# scorer uses the configured weight
# --------------------------------------------------------------------------- #
def _off_hours_alert(level: int = 5) -> Alert:
    # 02:00 UTC is outside the default 08-18 UTC window.
    return Alert(
        id="A1",
        timestamp=datetime(2026, 1, 1, 2, 0, tzinfo=timezone.utc),
        agent_id="1", agent_name="h", rule_id="5710",
        rule_description="auth failure", rule_level=level,
        source_ip="203.0.113.7", user="jdoe", mitre_techniques=[],
    )


def test_scorer_defaults_off_hours_bonus_to_the_class_constant():
    assert RiskScorer().off_hours_bonus == RiskScorer.BONUS_OFF_HOURS


def test_scorer_uses_custom_off_hours_bonus():
    base = int(5 * 6.6)  # 33
    default = RiskScorer().score_breakdown(_off_hours_alert())[0]
    heavier = RiskScorer(off_hours_bonus=30).score_breakdown(_off_hours_alert())[0]
    assert default == base + 10
    assert heavier == base + 30


# --------------------------------------------------------------------------- #
# triage agent applies the live setting end-to-end
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_triage_agent_applies_live_off_hours_weight(fake_broker, fake_cache, fake_config_service):
    fake_config_service.store[SCORING_SETTINGS_KEY] = {
        "business_hours_start": 8, "business_hours_end": 18, "timezone": "UTC", "off_hours_bonus": 30,
    }
    agent = TriageAgent(broker=fake_broker, cache=fake_cache, config_service=fake_config_service)
    payload = {
        "id": "ALERT-OH", "timestamp": datetime(2026, 1, 1, 2, 0, tzinfo=timezone.utc).isoformat(),
        "agent_id": "1", "agent_name": "h", "rule_id": "5710",
        "rule_description": "auth failure", "rule_level": 5,
        "source_ip": "203.0.113.7", "user": "jdoe", "mitre_techniques": [],
    }
    result = await agent.process(payload)
    assert result["risk_score"] == int(5 * 6.6) + 30
    assert any("fuera del horario laboral" in t and "+30" in t for t in result["risk_score_basis"])


# --------------------------------------------------------------------------- #
# API round-trip
# --------------------------------------------------------------------------- #
def test_api_get_returns_defaults_when_unset(api_test_client):
    assert api_test_client.get("/scoring-settings").json() == DEFAULTS


def test_api_put_persists_and_get_reflects(api_test_client):
    payload = {"business_hours_start": 9, "business_hours_end": 17, "timezone": "Europe/Madrid", "off_hours_bonus": 20}
    assert api_test_client.put("/scoring-settings", json=payload).status_code == 200
    assert api_test_client.get("/scoring-settings").json() == payload


def test_api_put_rejects_invalid_with_400(api_test_client):
    assert api_test_client.put("/scoring-settings", json={"timezone": "Nowhere/Nope"}).status_code == 400
    assert api_test_client.put("/scoring-settings", json={"business_hours_start": 18, "business_hours_end": 8}).status_code == 400
