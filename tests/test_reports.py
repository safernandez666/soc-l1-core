"""Case report (``api/reports.py``): aggregates a case + its incidents into a
client-ready document. Without an LLM configured, the executive summary is the
deterministic heuristic.
"""

from __future__ import annotations

import asyncio


def _seed_case(fake_cache):
    async def seed():
        await fake_cache.set_json("incident:I1", {
            "id": "I1", "source_ip": "203.0.113.7", "user": "jdoe", "agent_name": "DC01",
            "title": "Fuerza bruta", "priority": "high", "status": "open", "risk_score": 76,
            "category": "brute_force", "created_at": "2026-11-09T01:00:00+00:00",
            "mitre_techniques": ["T1110"], "narrative": "Intentos de login fallidos.",
            "actions_executed": [{"action_type": "block_ip", "status": "approved"}],
            "execution_log": [{"at": "2026-11-09T01:05:00+00:00", "event": "action_executed", "action_type": "block_ip"}],
        })
        await fake_cache.set_json("incident:I2", {
            "id": "I2", "source_ip": "203.0.113.7", "user": "jdoe", "agent_name": "DC01",
            "title": "Login exitoso sospechoso", "priority": "critical", "status": "open", "risk_score": 86,
            "category": "intrusion", "created_at": "2026-11-09T02:00:00+00:00",
            "mitre_techniques": ["T1078"], "narrative": "Acceso válido tras la fuerza bruta.",
            "actions_executed": [],
            "execution_log": [],
        })
        from core.cases import correlate_incident
        await correlate_incident(fake_cache, await fake_cache.get_json("incident:I1"), 24 * 3600)
        return await correlate_incident(fake_cache, await fake_cache.get_json("incident:I2"), 24 * 3600)
    return asyncio.run(seed())


def test_case_report_aggregates(api_test_client, fake_cache):
    cid = _seed_case(fake_cache)
    d = api_test_client.get(f"/cases/{cid}/report").json()
    assert d["case"]["id"] == cid and d["case"]["incident_count"] == 2
    # MITRE is the union across incidents.
    assert set(d["mitre"]) == {"T1110", "T1078"}
    # Two incidents, ordered oldest-first.
    assert [i["id"] for i in d["incidents"]] == ["I1", "I2"]
    # Entities carried from the case (shared IP + account).
    assert {e["type"] for e in d["entities"]} == {"ip", "user"}
    # One response action (block_ip from I1) is aggregated.
    assert len(d["actions"]) == 1 and d["actions"][0]["action_type"] == "block_ip"
    # No LLM configured in tests -> heuristic summary mentioning the case.
    assert d["summary"]["mode"] == "heuristic" and cid in d["summary"]["text"]
    # Timeline is chronological and includes the creations + the action.
    ats = [e["at"] for e in d["timeline"]]
    assert ats == sorted(ats) and len(d["timeline"]) >= 3


def test_case_report_404(api_test_client):
    assert api_test_client.get("/cases/CASE-nope/report").status_code == 404
