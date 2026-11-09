"""Detection catalog (``core.detections``) + its API: the rule-level inventory
of what fires in this deployment, mapped to MITRE, with coverage vs ATT&CK.
"""

from __future__ import annotations

import asyncio

import pytest

from core.detections import (
    backfill_detections,
    coverage_from_catalog,
    load_catalog,
    record_detection,
)


@pytest.mark.asyncio
async def test_record_counts_every_firing_and_merges_mitre(fake_cache):
    await record_detection(fake_cache, {"rule_id": "60204", "rule_description": "Logon failures", "rule_level": 10, "mitre_techniques": ["T1110"]})
    await record_detection(fake_cache, {"rule_id": "60204", "rule_description": "Logon failures", "rule_level": 10, "mitre_techniques": ["T1110.001"]})
    cat = await load_catalog(fake_cache)
    r = next(x for x in cat if x["rule_id"] == "60204")
    assert r["count"] == 2  # every firing counts, even a repeat
    assert "T1110" in r["mitre"] and "T1110.001" in r["mitre"]
    assert r["level"] == 10


@pytest.mark.asyncio
async def test_record_ignores_alert_without_rule_id(fake_cache):
    await record_detection(fake_cache, {"rule_description": "x"})
    assert await load_catalog(fake_cache) == []


def test_coverage_counts_base_techniques():
    rules = [{"mitre": ["T1110", "T1078.001"]}, {"mitre": ["T1110.002"]}]
    cov = coverage_from_catalog(rules, total_techniques=200)
    assert cov["covered_count"] == 2  # base T1110 + T1078
    assert {t["id"] for t in cov["techniques"]} == {"T1110", "T1078"}
    assert next(t for t in cov["techniques"] if t["id"] == "T1110")["rule_count"] == 2
    assert cov["total"] == 200 and cov["pct"] == round(2 / 200 * 100, 1)


@pytest.mark.asyncio
async def test_backfill_from_incidents_runs_once(fake_cache):
    incs = [{"id": "I1", "rule_id": "5710", "title": "SSH brute force", "mitre_techniques": ["T1110"]},
            {"id": "I2"}]  # no rule_id -> skipped
    assert await backfill_detections(fake_cache, incs) == 1
    assert await backfill_detections(fake_cache, incs) == 0  # flag set
    cat = await load_catalog(fake_cache)
    assert any(r["rule_id"] == "5710" for r in cat)


def test_detections_api(api_test_client, fake_cache):
    asyncio.run(record_detection(fake_cache, {"rule_id": "60204", "rule_description": "Logon failures", "rule_level": 10, "mitre_techniques": ["T1110"]}))
    d = api_test_client.get("/detections").json()
    assert d["coverage"]["covered_count"] >= 1 and d["coverage"]["total"] > 0
    assert any(r["rule_id"] == "60204" for r in d["rules"])
    # covered technique carries its MITRE name from the matrix.
    t = next((x for x in d["coverage"]["techniques"] if x["id"] == "T1110"), None)
    assert t is not None and t.get("name")
