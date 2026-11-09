"""Tests for EnrichmentAgent -- calls every ENABLED enricher plugin, not a
hardcoded list of vendor clients (task-5-brief.md, Step 1), and actually
writes its results onto the incident (final-review findings C2 and C3).

Uses ``make_loaded_plugin`` + ``RecordingEnricher`` (``tests/conftest.py``)
rather than the real ``plugins/`` tree for the behavioural cases: the real
enrichers reach for a live Wazuh indexer and a live directory, so driving
them here would be a slow network test that asserts nothing about this
agent. The registry shape they are given is the real one -- a real
``PluginManifest`` plus a module exposing ``enricher``.
"""

from __future__ import annotations

import pytest

from agents.enrichment_agent import EnrichmentAgent
from api.plugin_state import set_plugin_enabled
from core.models import (
    ACCOUNT_RESOLUTION_EXACT,
    ACCOUNT_RESOLUTION_NOT_CHECKED,
    ACCOUNT_RESOLUTION_NOT_FOUND,
    Incident,
)
from plugins.ad.ldap_client import ADUser

AD_USER = ADUser(
    dn="CN=Jane Doe,OU=Staff,DC=example,DC=local",
    sam="jdoe",
    display_name="Jane Doe",
    mail="jdoe@example.com",
    department="Finance",
    title="Analyst",
    manager="CN=Boss,OU=Staff,DC=example,DC=local",
    member_of=["CN=Domain Users,DC=example,DC=local", "CN=Finance,DC=example,DC=local"],
    account_enabled=True,
    locked_out=False,
    user_account_control=512,
)


def _incident(**overrides) -> dict:
    payload = {"id": "INC-1", "user": "jdoe"}
    payload.update(overrides)
    return payload


@pytest.mark.asyncio
async def test_enrichment_agent_calls_every_enricher_plugin(
    fake_broker, fake_cache, make_loaded_plugin
):
    registry = {
        "alpha": make_loaded_plugin("alpha", types=["enricher"]),
        "beta": make_loaded_plugin("beta", types=["enricher"]),
        "gamma": make_loaded_plugin("gamma", types=["action"], action_types=["block_ip"]),
    }
    registry["alpha"].module.enricher.result = {"alpha_data": 1}
    registry["beta"].module.enricher.result = {"beta_data": 2}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident())

    assert sorted(result["enrichment_sources"]) == ["alpha", "beta"]
    assert result["enrichment"] == {"alpha": {"alpha_data": 1}, "beta": {"beta_data": 2}}
    # An action-only plugin is never asked to enrich.
    assert registry["gamma"].module.action.calls == []


@pytest.mark.asyncio
async def test_a_failing_plugin_does_not_stop_the_others(
    fake_broker, fake_cache, make_loaded_plugin
):
    registry = {
        "boom": make_loaded_plugin("boom", types=["enricher"]),
        "fine": make_loaded_plugin("fine", types=["enricher"]),
    }
    registry["boom"].module.enricher.raises = RuntimeError("vendor exploded")
    registry["fine"].module.enricher.result = {"ok": True}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident())

    assert result["enrichment_sources"] == ["fine"]
    assert "boom" not in result["enrichment"]


# ---------------------------------------------------------------------------
# C2: enabled-state filtering and config delivery
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_a_disabled_plugin_is_never_invoked(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """The marketplace's enable/disable toggle must have a real runtime
    effect: a disabled plugin's ``enrich`` must not be CALLED, not merely
    have its output discarded afterwards.
    """
    registry = {
        "on": make_loaded_plugin("on", types=["enricher"]),
        "off": make_loaded_plugin("off", types=["enricher"]),
    }
    registry["on"].module.enricher.result = {"data": 1}
    registry["off"].module.enricher.result = {"data": 2}
    await set_plugin_enabled(fake_config_service, "on", True)
    await set_plugin_enabled(fake_config_service, "off", False)

    agent = EnrichmentAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        config_service=fake_config_service,
    )
    result = await agent.process(_incident())

    assert registry["on"].module.enricher.calls, "the enabled plugin should have run"
    assert registry["off"].module.enricher.calls == [], "a disabled plugin must not be called"
    assert result["enrichment_sources"] == ["on"]


@pytest.mark.asyncio
async def test_enabled_state_is_re_read_for_every_incident(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """An operator disabling a plugin mid-run takes effect on the NEXT
    incident -- the check is live, not a snapshot taken at agent startup.
    """
    registry = {"p": make_loaded_plugin("p", types=["enricher"])}
    registry["p"].module.enricher.result = {"data": 1}
    await set_plugin_enabled(fake_config_service, "p", True)

    agent = EnrichmentAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        config_service=fake_config_service,
    )
    assert (await agent.process(_incident()))["enrichment_sources"] == ["p"]

    await set_plugin_enabled(fake_config_service, "p", False)
    assert (await agent.process(_incident()))["enrichment_sources"] == []
    assert len(registry["p"].module.enricher.calls) == 1


@pytest.mark.asyncio
async def test_operator_override_is_pushed_into_the_plugin(
    fake_broker, fake_cache, fake_config_service, make_loaded_plugin
):
    """A plugin that accepts runtime reconfiguration is handed the
    operator's RAW stored override -- NOT merged with manifest defaults.

    Regression guard (re-review of finding C2's fix): this used to hand
    ``reconfigure`` the manifest-defaults-merged view
    (``api.plugin_state.effective_config``), which made every field the
    operator never touched look "explicitly set to the manifest default"
    to ``plugins.base.pick_config``. ``port`` is never overridden here, so
    it must NOT appear in what reaches ``reconfigure`` at all.
    """
    schema = {
        "type": "object",
        "properties": {"host": {"type": "string", "default": "default-host"},
                       "port": {"type": "integer", "default": 389}},
    }
    registry = {"dir": make_loaded_plugin("dir", types=["enricher"], config_schema=schema)}
    await set_plugin_enabled(fake_config_service, "dir", True)
    await fake_config_service.set("plugin_config:dir", {"host": "operator-host"})

    agent = EnrichmentAgent(
        broker=fake_broker,
        cache=fake_cache,
        registry=registry,
        config_service=fake_config_service,
    )
    await agent.process(_incident())

    assert registry["dir"].module.enricher.configs == [{"host": "operator-host"}]


# ---------------------------------------------------------------------------
# C3: enrichment reaches the incident
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_enrichment_survives_the_incident_model_round_trip(
    fake_broker, fake_cache, make_loaded_plugin
):
    """``NarratorAgent`` rebuilds ``Incident(**payload)``; before C3 there
    was no ``enrichment`` field, so pydantic silently dropped the whole
    thing (``extra="ignore"``).
    """
    registry = {"dir": make_loaded_plugin("dir", types=["enricher"])}
    registry["dir"].module.enricher.result = {"ad_user": AD_USER}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(
        _incident(alert_id="A-1", created_at="2026-11-04T00:00:00+00:00",
                  title="t", description="d")
    )

    incident = Incident(**result)
    assert incident.enrichment["dir"]["ad_user"]["sam"] == "jdoe"
    assert incident.enrichment_sources == ["dir"]
    # The rich plugin object was flattened to JSON-safe data on the way in.
    assert isinstance(result["enrichment"]["dir"]["ad_user"], dict)


@pytest.mark.asyncio
async def test_directory_result_populates_user_context_and_resolution(
    fake_broker, fake_cache, make_loaded_plugin
):
    registry = {"dir": make_loaded_plugin("dir", types=["enricher"])}
    registry["dir"].module.enricher.result = {"ad_user": AD_USER}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident())

    assert result["account_resolution"] == ACCOUNT_RESOLUTION_EXACT
    user_context = result["user_context"]
    assert user_context["upn"] == "jdoe@example.com"
    assert user_context["display_name"] == "Jane Doe"
    assert user_context["department"] == "Finance"
    assert user_context["job_title"] == "Analyst"
    assert "CN=Finance,DC=example,DC=local" in user_context["groups"]

    # It must validate as the real model the planner/LLM prompt read.
    incident = Incident(
        id="INC-1", alert_id="A-1", created_at="2026-11-04T00:00:00+00:00",
        title="t", description="d", **{
            "user_context": user_context,
            "account_resolution": result["account_resolution"],
        },
    )
    assert incident.user_context is not None
    assert incident.has_user_context is True


@pytest.mark.asyncio
async def test_directory_miss_is_not_found_and_is_not_an_enrichment_source(
    fake_broker, fake_cache, make_loaded_plugin
):
    """A lookup that ran and found nothing: ``not_found``, no
    ``user_context``, and NOT listed as a source (C3's sources predicate --
    "returned data", not "didn't raise").
    """
    registry = {"dir": make_loaded_plugin("dir", types=["enricher"])}
    registry["dir"].module.enricher.result = {"ad_user": None}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident())

    assert result["account_resolution"] == ACCOUNT_RESOLUTION_NOT_FOUND
    assert "user_context" not in result
    assert result["enrichment_sources"] == []
    # The raw result is still recorded -- "we looked and found nothing" is
    # itself worth keeping.
    assert result["enrichment"]["dir"] == {"ad_user": None}


@pytest.mark.asyncio
async def test_no_user_on_the_incident_leaves_resolution_not_checked(
    fake_broker, fake_cache, make_loaded_plugin
):
    """With no account to look up, an empty result says nothing about any
    account -- the resolution must stay ``not_checked``, not become
    ``not_found``."""
    registry = {"dir": make_loaded_plugin("dir", types=["enricher"])}
    registry["dir"].module.enricher.result = {"ad_user": None}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process({"id": "INC-1"})

    assert result.get("account_resolution", ACCOUNT_RESOLUTION_NOT_CHECKED) == (
        ACCOUNT_RESOLUTION_NOT_CHECKED
    )


@pytest.mark.asyncio
async def test_no_directory_enricher_leaves_resolution_untouched(
    fake_broker, fake_cache, make_loaded_plugin
):
    registry = {"other": make_loaded_plugin("other", types=["enricher"])}
    registry["other"].module.enricher.result = {"user_activity": {"total_sessions": 3}}

    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident())

    assert "account_resolution" not in result
    assert result["enrichment_sources"] == ["other"]


@pytest.mark.asyncio
async def test_a_reputation_result_with_a_country_populates_source_geo(
    fake_broker, fake_cache, make_loaded_plugin
):
    """A reputation enricher that reports the source IP's country (AbuseIPDB
    shape: ISO-2 under ``details.country``) must land on ``source_geo`` with a
    normalized name + centroid lat/lon, so the attack-origins map has data."""
    registry = {"rep": make_loaded_plugin("rep", types=["enricher"])}
    registry["rep"].module.enricher.result = {
        "is_malicious": True,
        "confidence_score": 80,
        "threat_types": [],
        "source": "AbuseIPDB",
        "details": {"country": "RU", "isp": "EvilISP"},
    }
    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(
        _incident(source_ip="203.0.113.9", alert_id="A-1",
                  created_at="2026-11-04T00:00:00+00:00", title="t", description="d")
    )

    assert result["source_geo"] == {
        "country": "Rusia",
        "country_code": "RU",
        "lat": 61.5,
        "lon": 105.3,
        "isp": "EvilISP",
    }
    # And it survives rehydration into the typed model (what NarratorAgent does).
    assert Incident(**result).source_geo.country_code == "RU"


@pytest.mark.asyncio
async def test_a_reputation_result_without_a_country_leaves_source_geo_unset(
    fake_broker, fake_cache, make_loaded_plugin
):
    registry = {"rep": make_loaded_plugin("rep", types=["enricher"])}
    registry["rep"].module.enricher.result = {
        "is_malicious": False,
        "confidence_score": 0,
        "details": {"isp": "SomeISP"},
        "source": "AbuseIPDB",
    }
    agent = EnrichmentAgent(broker=fake_broker, cache=fake_cache, registry=registry)
    result = await agent.process(_incident(source_ip="203.0.113.9"))
    assert result.get("source_geo") is None
