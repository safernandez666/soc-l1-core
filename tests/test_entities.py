"""Entity store (``core.entities``) + its API: durable per-entity history that
powers the incident detail's "¿ya vimos esto?" block. Phase 1 -- observe/display
only, no scoring, no Cases.
"""

from __future__ import annotations

import asyncio

import pytest

from core.entities import (
    backfill_entities,
    extract_entities,
    get_entity,
    historical_context,
    normalize_host,
    normalize_ip,
    normalize_user,
    record_incident_entities,
    record_incident_verdict,
)


# --------------------------------------------------------------------------- #
# Normalization
# --------------------------------------------------------------------------- #
def test_normalize_ip_keeps_routable_drops_noise():
    assert normalize_ip("203.0.113.7") == "203.0.113.7"
    assert normalize_ip("192.168.1.57") == "192.168.1.57"  # LAN IPs ARE meaningful
    assert normalize_ip("127.0.0.1") is None
    assert normalize_ip("::1") is None
    assert normalize_ip("unknown") is None
    assert normalize_ip("not-an-ip") is None
    assert normalize_ip(None) is None


def test_normalize_user_strips_domain_and_lowercases():
    assert normalize_user("LAB\\\\svc_backup") == "svc_backup"
    assert normalize_user("jdoe@lab.local") == "jdoe"
    assert normalize_user("Administrator") == "administrator"
    assert normalize_user("unknown") is None
    assert normalize_user("") is None


def test_normalize_host():
    assert normalize_host("DC01") == "dc01"
    assert normalize_host("unknown") is None


def test_extract_entities_from_incident():
    inc = {"id": "INC-1", "source_ip": "203.0.113.7", "user": "LAB\\\\jdoe", "agent_name": "DC01"}
    got = extract_entities(inc)
    assert (("ip", "203.0.113.7", "203.0.113.7")) in got
    assert ("user", "jdoe", "LAB\\\\jdoe") in got
    assert ("host", "dc01", "DC01") in got


# --------------------------------------------------------------------------- #
# Store upsert / idempotency
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_record_is_idempotent_per_incident(fake_cache):
    inc = {"id": "INC-1", "source_ip": "203.0.113.7", "user": "jdoe", "agent_name": "DC01"}
    await record_incident_entities(fake_cache, inc)
    await record_incident_entities(fake_cache, inc)  # same incident twice
    ent = await get_entity(fake_cache, "ip", "203.0.113.7")
    assert ent["count"] == 1 and ent["incident_ids"] == ["INC-1"]


@pytest.mark.asyncio
async def test_record_counts_distinct_incidents(fake_cache):
    await record_incident_entities(fake_cache, {"id": "INC-1", "source_ip": "203.0.113.7"})
    await record_incident_entities(fake_cache, {"id": "INC-2", "source_ip": "203.0.113.7"})
    ent = await get_entity(fake_cache, "ip", "203.0.113.7")
    assert ent["count"] == 2 and set(ent["incident_ids"]) == {"INC-1", "INC-2"}
    assert ent["first_seen"] and ent["last_seen"]


@pytest.mark.asyncio
async def test_record_sets_90d_ttl(fake_cache):
    await record_incident_entities(fake_cache, {"id": "INC-1", "source_ip": "203.0.113.7"})
    assert fake_cache.ttls["entity:ip:203.0.113.7"] == 90 * 24 * 3600


@pytest.mark.asyncio
async def test_get_entity_unknown_type_or_value(fake_cache):
    assert await get_entity(fake_cache, "bogus", "x") is None
    assert await get_entity(fake_cache, "ip", "203.0.113.7") is None  # never seen


@pytest.mark.asyncio
async def test_historical_context_flags_recurring(fake_cache):
    await record_incident_entities(fake_cache, {"id": "INC-1", "source_ip": "203.0.113.7", "user": "jdoe"})
    await record_incident_entities(fake_cache, {"id": "INC-2", "source_ip": "203.0.113.7", "user": "jdoe"})
    ctx = await historical_context(fake_cache, {"id": "INC-2", "source_ip": "203.0.113.7", "user": "jdoe"})
    ip = next(e for e in ctx if e["type"] == "ip")
    assert ip["count"] == 2 and ip["seen_before"] is True
    assert ip["other_incident_ids"] == ["INC-1"]  # excludes the current incident


# --------------------------------------------------------------------------- #
# Backfill
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_backfill_runs_once(fake_cache):
    incs = [{"id": "INC-1", "source_ip": "203.0.113.7"}, {"id": "INC-2", "source_ip": "198.51.100.2"}]
    first = await backfill_entities(fake_cache, incs)
    assert first == 2
    second = await backfill_entities(fake_cache, incs)  # flag set -> no-op
    assert second == 0


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def _seed(fake_cache, incident):
    asyncio.run(fake_cache.set_json(f"incident:{incident['id']}", incident))


def test_incident_detail_embeds_entities(api_test_client, fake_cache):
    inc = {"id": "INC-E1", "source_ip": "203.0.113.7", "user": "jdoe", "agent_name": "DC01"}
    _seed(fake_cache, inc)
    asyncio.run(record_incident_entities(fake_cache, inc))
    d = api_test_client.get("/incidents/INC-E1").json()
    kinds = {e["type"]: e for e in d["entities"]}
    assert kinds["ip"]["value"] == "203.0.113.7" and kinds["ip"]["count"] == 1
    assert "user" in kinds and "host" in kinds


def test_entities_endpoint_history_and_404(api_test_client, fake_cache):
    asyncio.run(record_incident_entities(fake_cache, {"id": "INC-X", "source_ip": "203.0.113.7"}))
    ok = api_test_client.get("/entities/ip/203.0.113.7")
    assert ok.status_code == 200 and ok.json()["count"] == 1
    assert api_test_client.get("/entities/ip/8.8.8.8").status_code == 404
    assert api_test_client.get("/entities/bogus/x").status_code == 404


# --------------------------------------------------------------------------- #
# Verdicts (Fase 3)
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_record_verdict_tallies_on_entities(fake_cache):
    inc = {"id": "INC-1", "source_ip": "203.0.113.7", "user": "jdoe"}
    await record_incident_entities(fake_cache, inc)
    await record_incident_verdict(fake_cache, inc, "false_positive")
    assert (await get_entity(fake_cache, "ip", "203.0.113.7"))["verdicts"] == {"false_positive": 1}
    assert (await get_entity(fake_cache, "user", "jdoe"))["verdicts"] == {"false_positive": 1}


@pytest.mark.asyncio
async def test_changing_verdict_moves_the_tally(fake_cache):
    inc = {"id": "INC-1", "source_ip": "203.0.113.7"}
    await record_incident_entities(fake_cache, inc)
    await record_incident_verdict(fake_cache, inc, "false_positive")
    await record_incident_verdict(fake_cache, inc, "true_positive", previous="false_positive")
    assert (await get_entity(fake_cache, "ip", "203.0.113.7"))["verdicts"] == {"true_positive": 1}


@pytest.mark.asyncio
async def test_historical_context_surfaces_past_verdicts(fake_cache):
    a = {"id": "A", "source_ip": "203.0.113.7"}
    await record_incident_entities(fake_cache, a)
    await record_incident_verdict(fake_cache, a, "false_positive")
    b = {"id": "B", "source_ip": "203.0.113.7"}
    await record_incident_entities(fake_cache, b)
    ctx = await historical_context(fake_cache, b)
    ip = next(e for e in ctx if e["type"] == "ip")
    assert ip["verdicts"] == {"false_positive": 1}


def test_resolve_with_verdict_records_on_entities(api_test_client, fake_cache):
    async def seed():
        inc = {"id": "INC-V1", "source_ip": "203.0.113.7", "status": "in_progress"}
        await fake_cache.set_json("incident:INC-V1", inc)
        await record_incident_entities(fake_cache, inc)
    asyncio.run(seed())
    r = api_test_client.post("/incidents/INC-V1/resolve", json={"status": "resolved", "verdict": "false_positive"})
    assert r.status_code == 200
    assert api_test_client.get("/incidents/INC-V1").json()["verdict"] == "false_positive"
    assert api_test_client.get("/entities/ip/203.0.113.7").json()["verdicts"] == {"false_positive": 1}


def test_resolve_rejects_an_invalid_verdict(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-V2", {"id": "INC-V2", "status": "open"}))
    r = api_test_client.post("/incidents/INC-V2/resolve", json={"status": "resolved", "verdict": "maybe"})
    assert r.status_code == 400
