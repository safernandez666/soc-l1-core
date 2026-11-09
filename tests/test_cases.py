"""Case correlation (``core.cases``) + its API: incidents sharing an IP/account
within the window fold into one Case; host does NOT correlate; a bridging
incident merges cases; a case auto-closes when all members are terminal and
re-opens when a new one arrives.
"""

from __future__ import annotations

import asyncio

import pytest

from core.cases import (
    case_id_for_incident,
    correlate_incident,
    refresh_case_status,
)
from core.correlation_settings import (
    DEFAULTS,
    load_correlation_settings,
    normalize_correlation_settings,
)

W = 24 * 3600


async def _corr(cache, inc):
    return await correlate_incident(cache, inc, W)


# --------------------------------------------------------------------------- #
# Correlation
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_shared_ip_folds_into_one_case(fake_cache):
    c1 = await _corr(fake_cache, {"id": "INC-1", "source_ip": "203.0.113.7", "priority": "high"})
    c2 = await _corr(fake_cache, {"id": "INC-2", "source_ip": "203.0.113.7", "priority": "critical"})
    assert c1 == c2
    case = await fake_cache.get_json(f"case:{c1}")
    assert set(case["incident_ids"]) == {"INC-1", "INC-2"}
    assert case["priority"] == "critical"  # max over members


@pytest.mark.asyncio
async def test_shared_user_folds_even_across_ips(fake_cache):
    c1 = await _corr(fake_cache, {"id": "A", "user": "jdoe", "source_ip": "203.0.113.7"})
    c2 = await _corr(fake_cache, {"id": "B", "user": "LAB\\jdoe", "source_ip": "198.51.100.2"})
    assert c1 == c2  # same account, different IP


@pytest.mark.asyncio
async def test_distinct_entities_distinct_cases(fake_cache):
    c1 = await _corr(fake_cache, {"id": "A", "source_ip": "203.0.113.7"})
    c2 = await _corr(fake_cache, {"id": "B", "source_ip": "198.51.100.2"})
    assert c1 != c2


@pytest.mark.asyncio
async def test_host_does_not_correlate(fake_cache):
    # Same host, different IPs -> must NOT fold (host would glue a busy server).
    c1 = await _corr(fake_cache, {"id": "A", "agent_name": "DC01", "source_ip": "203.0.113.7"})
    c2 = await _corr(fake_cache, {"id": "B", "agent_name": "DC01", "source_ip": "198.51.100.2"})
    assert c1 != c2


@pytest.mark.asyncio
async def test_no_correlatable_entity_returns_none(fake_cache):
    # Only a host, no IP/account -> nothing strong to group on.
    assert await _corr(fake_cache, {"id": "A", "agent_name": "DC01"}) is None


@pytest.mark.asyncio
async def test_bridging_incident_merges_cases(fake_cache):
    a = await _corr(fake_cache, {"id": "A", "source_ip": "203.0.113.7"})
    b = await _corr(fake_cache, {"id": "B", "user": "jdoe"})
    assert a != b
    merged = await _corr(fake_cache, {"id": "C", "source_ip": "203.0.113.7", "user": "jdoe"})
    case = await fake_cache.get_json(f"case:{merged}")
    assert set(case["incident_ids"]) == {"A", "B", "C"}
    absorbed = a if merged == b else b
    assert await fake_cache.get_json(f"case:{absorbed}") is None  # gone
    assert await case_id_for_incident(fake_cache, "A") == merged  # reverse index repointed
    assert await case_id_for_incident(fake_cache, "B") == merged


@pytest.mark.asyncio
async def test_window_expiry_starts_a_new_case(fake_cache):
    c1 = await _corr(fake_cache, {"id": "A", "source_ip": "203.0.113.7"})
    # Simulate the window elapsing: the entity->case index is what Redis expires.
    await fake_cache.delete("caseidx:ip:203.0.113.7")
    c2 = await _corr(fake_cache, {"id": "B", "source_ip": "203.0.113.7"})
    assert c1 != c2


# --------------------------------------------------------------------------- #
# Lifecycle
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_case_closes_when_all_resolved_and_reopens(fake_cache):
    await fake_cache.set_json("incident:A", {"id": "A", "source_ip": "203.0.113.7", "status": "open"})
    await fake_cache.set_json("incident:B", {"id": "B", "source_ip": "203.0.113.7", "status": "open"})
    await _corr(fake_cache, await fake_cache.get_json("incident:A"))
    cid = await _corr(fake_cache, await fake_cache.get_json("incident:B"))

    a = await fake_cache.get_json("incident:A"); a["status"] = "resolved"
    await fake_cache.set_json("incident:A", a)
    assert (await refresh_case_status(fake_cache, "A"))["status"] == "open"  # B still open

    b = await fake_cache.get_json("incident:B"); b["status"] = "contained"
    await fake_cache.set_json("incident:B", b)
    assert (await refresh_case_status(fake_cache, "B"))["status"] == "closed"  # all terminal

    # A new correlated incident re-opens the (still-indexed) case.
    c = {"id": "C", "source_ip": "203.0.113.7", "status": "open"}
    await fake_cache.set_json("incident:C", c)
    assert await _corr(fake_cache, c) == cid
    assert (await fake_cache.get_json(f"case:{cid}"))["status"] == "open"


# --------------------------------------------------------------------------- #
# Correlation settings
# --------------------------------------------------------------------------- #
def test_normalize_correlation_settings():
    assert normalize_correlation_settings({"window_hours": 48}) == {"window_hours": 48}
    with pytest.raises(ValueError):
        normalize_correlation_settings({"window_hours": 0})
    with pytest.raises(ValueError):
        normalize_correlation_settings({"window_hours": 10000})


@pytest.mark.asyncio
async def test_load_correlation_defaults():
    assert await load_correlation_settings(None) == DEFAULTS


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_cases_api_list_and_detail(api_test_client, fake_cache):
    async def seed():
        await fake_cache.set_json("incident:A", {"id": "A", "source_ip": "203.0.113.7", "status": "open", "priority": "high", "title": "t"})
        await fake_cache.set_json("incident:B", {"id": "B", "source_ip": "203.0.113.7", "status": "open", "priority": "critical", "title": "t"})
        await correlate_incident(fake_cache, await fake_cache.get_json("incident:A"), W)
        return await correlate_incident(fake_cache, await fake_cache.get_json("incident:B"), W)

    cid = asyncio.run(seed())
    lst = api_test_client.get("/cases").json()
    assert len(lst) == 1 and lst[0]["incident_count"] == 2 and lst[0]["priority"] == "critical"
    d = api_test_client.get(f"/cases/{cid}").json()
    assert {i["id"] for i in d["incidents"]} == {"A", "B"}
    assert api_test_client.get("/cases/CASE-nope").status_code == 404


def test_incident_detail_carries_case_id(api_test_client, fake_cache):
    async def seed():
        await fake_cache.set_json("incident:INC-C1", {"id": "INC-C1", "source_ip": "203.0.113.7", "status": "open"})
        return await correlate_incident(fake_cache, await fake_cache.get_json("incident:INC-C1"), W)

    cid = asyncio.run(seed())
    assert api_test_client.get("/incidents/INC-C1").json()["case_id"] == cid


def test_correlation_settings_api(api_test_client):
    assert api_test_client.get("/correlation-settings").json() == {"window_hours": 24}
    assert api_test_client.put("/correlation-settings", json={"window_hours": 48}).status_code == 200
    assert api_test_client.get("/correlation-settings").json() == {"window_hours": 48}
    assert api_test_client.put("/correlation-settings", json={"window_hours": 0}).status_code == 400


def test_close_case_resolves_its_incidents(api_test_client, fake_cache):
    async def seed():
        await fake_cache.set_json("incident:C1", {"id": "C1", "source_ip": "203.0.113.7", "status": "open"})
        await fake_cache.set_json("incident:C2", {"id": "C2", "source_ip": "203.0.113.7", "status": "in_progress"})
        await correlate_incident(fake_cache, await fake_cache.get_json("incident:C1"), W)
        return await correlate_incident(fake_cache, await fake_cache.get_json("incident:C2"), W)
    cid = asyncio.run(seed())
    r = api_test_client.post(f"/cases/{cid}/close")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "closed" and body["incidents_resolved"] == 2
    assert asyncio.run(fake_cache.get_json("incident:C1"))["status"] == "resolved"
    assert asyncio.run(fake_cache.get_json("incident:C2"))["status"] == "resolved"


def test_close_case_404(api_test_client):
    assert api_test_client.post("/cases/CASE-nope/close").status_code == 404


# --------------------------------------------------------------------------- #
# Rule-burst fallback (entity-less incidents)
# --------------------------------------------------------------------------- #
@pytest.mark.asyncio
async def test_rule_burst_groups_entityless_incidents_across_hosts(fake_cache):
    a = await _corr(fake_cache, {"id": "A", "agent_name": "pve01", "rule_id": "550", "title": "FIM"})
    b = await _corr(fake_cache, {"id": "B", "agent_name": "pve02", "rule_id": "550", "title": "FIM"})
    c = await _corr(fake_cache, {"id": "C", "agent_name": "pve03", "rule_id": "550", "title": "FIM"})
    assert a == b == c  # same rule across hosts -> one case
    case = await fake_cache.get_json(f"case:{a}")
    assert set(case["incident_ids"]) == {"A", "B", "C"}
    assert case["rule_id"] == "550"
    assert {e["value"] for e in case["entities"]} == {"pve01", "pve02", "pve03"}  # hosts shown


@pytest.mark.asyncio
async def test_rule_burst_distinct_rules_stay_separate(fake_cache):
    a = await _corr(fake_cache, {"id": "A", "agent_name": "pve01", "rule_id": "550"})
    b = await _corr(fake_cache, {"id": "B", "agent_name": "pve02", "rule_id": "554"})
    assert a != b


@pytest.mark.asyncio
async def test_entityless_without_rule_makes_no_case(fake_cache):
    assert await _corr(fake_cache, {"id": "A", "agent_name": "pve01"}) is None


@pytest.mark.asyncio
async def test_entity_rich_uses_entity_not_rule(fake_cache):
    # Same rule, different IPs -> entity correlation wins: different IPs = different cases.
    a = await _corr(fake_cache, {"id": "A", "source_ip": "203.0.113.7", "rule_id": "5710"})
    b = await _corr(fake_cache, {"id": "B", "source_ip": "198.51.100.2", "rule_id": "5710"})
    assert a != b
