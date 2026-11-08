"""``POST /mitre/backfill``: the model tags the backlog of untagged
incidents in batches, validated against the matrix, with provenance, and
never twice for the same incident."""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime, timedelta
from urllib.parse import quote

import pytest

from api.plugin_state import LLM_SETTINGS_KEY
from core.llm_client import LLMClient


def _seed(fake_cache, incident_id: str, techniques: list[str], days_ago: int = 0, **extra) -> None:
    created = (datetime.now(UTC) - timedelta(days=days_ago)).isoformat()
    asyncio.run(fake_cache.set_json(f"incident:{incident_id}", {
        "id": incident_id, "created_at": created, "category": "suspicious_activity", "status": "open",
        "priority": "medium", "title": f"Evento {incident_id}", "description": "Archivo de sistema modificado",
        "mitre_techniques": techniques, **extra,
    }))


def _enable_llm(fake_config_service) -> None:
    asyncio.run(fake_config_service.set(LLM_SETTINGS_KEY, {"settings": {"llm_provider": "openai", "llm_openai_api_key": "k"}}))


@pytest.fixture(autouse=True)
def _no_llm_from_env(monkeypatch):
    for name in ("LLM_PROVIDER", "LLM_OPENAI_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def test_without_a_model_the_backfill_refuses(api_test_client, fake_cache):
    _seed(fake_cache, "INC-1", [])
    resp = api_test_client.post("/mitre/backfill")
    assert resp.status_code == 409 and "IA" in resp.json()["detail"]


def test_backfill_tags_in_batches_with_provenance_and_never_twice(api_test_client, fake_cache, fake_config_service, monkeypatch):
    _enable_llm(fake_config_service)
    _seed(fake_cache, "INC-1", [])
    _seed(fake_cache, "INC-2", [], days_ago=1, description="Un evento distinto al primero")
    _seed(fake_cache, "INC-3", ["T1485"])                 # already tagged by the source: untouched
    _seed(fake_cache, "INC-OLD", [], days_ago=90)         # outside the window
    answers = {"INC-1": ["T1565.001", "Impact", "T9999"], "INC-2": []}
    asked = []

    async def fake_generate(self, prompt):
        incident_id = next(i for i in answers if f"Evento {i}" in prompt)
        asked.append(incident_id)
        return json.dumps({"mitre_techniques": answers[incident_id]})

    monkeypatch.setattr(LLMClient, "generate_strict", fake_generate)

    first = api_test_client.post("/mitre/backfill?days=30&limit=1").json()
    assert first["pending_before"] == 2 and first["processed"] == 1 and first["remaining"] == 1
    assert first["results"][0] == {"id": "INC-1", "status": "tagged", "techniques": ["T1565.001"]}
    stored = asyncio.run(fake_cache.get_json("incident:INC-1"))
    assert stored["mitre_techniques"] == ["T1565.001"] and stored["mitre_techniques_source"] == "ai"
    assert stored["title"] == "Evento INC-1"            # the rest of the incident is intact
    assert fake_cache.ttls["incident:INC-1"] > 2_000_000  # kept its remaining 30-day lifetime, not 1 h

    second = api_test_client.post("/mitre/backfill?days=30&limit=10").json()
    assert second["processed"] == 1 and second["left_untagged"] == 1 and second["remaining"] == 0
    stored = asyncio.run(fake_cache.get_json("incident:INC-2"))
    assert stored["mitre_techniques"] == [] and stored["mitre_techniques_source"] == "ai"

    third = api_test_client.post("/mitre/backfill?days=30&limit=10").json()
    assert third["pending_before"] == 0 and third["processed"] == 0
    assert asked == ["INC-1", "INC-2"]                   # each incident was asked about exactly once
    assert asyncio.run(fake_cache.get_json("incident:INC-3"))["mitre_techniques"] == ["T1485"]


def test_dry_run_asks_but_writes_nothing(api_test_client, fake_cache, fake_config_service, monkeypatch):
    _enable_llm(fake_config_service)
    _seed(fake_cache, "INC-1", [])

    async def fake_generate(self, prompt):
        return json.dumps({"mitre_techniques": ["T1070.004"]})

    monkeypatch.setattr(LLMClient, "generate_strict", fake_generate)
    body = api_test_client.post("/mitre/backfill?dry_run=1").json()
    assert body["dry_run"] is True and body["tagged"] == 1 and body["remaining"] == 1
    stored = asyncio.run(fake_cache.get_json("incident:INC-1"))
    assert stored["mitre_techniques"] == [] and "mitre_techniques_source" not in stored


def test_identical_events_are_asked_once_and_share_the_answer(api_test_client, fake_cache, fake_config_service, monkeypatch):
    """386 identical rootcheck events got three different answers before:
    now twins (same wording, different numbers) are one question."""
    _enable_llm(fake_config_service)
    for n in range(1, 5):
        _seed(fake_cache, f"INC-{n}", [], description=f"Alert from host{n}: file /dev/.lxc/proc/x present (pid {1000 + n})")
    _seed(fake_cache, "INC-9", [], title="Otro evento", description="Algo distinto")
    calls = []

    async def fake_generate(self, prompt):
        calls.append(prompt)
        return json.dumps({"mitre_techniques": ["T1564.001"] if "lxc" in prompt else []})

    monkeypatch.setattr(LLMClient, "generate_strict", fake_generate)
    body = api_test_client.post("/mitre/backfill?days=30&limit=100").json()
    assert body["processed"] == 5 and body["distinct_events"] == 2 and body["llm_calls"] == 2
    assert body["tagged"] == 4 and body["left_untagged"] == 1
    for n in range(1, 5):
        assert asyncio.run(fake_cache.get_json(f"incident:INC-{n}"))["mitre_techniques"] == ["T1564.001"]

    # The answer is remembered for the narrator and for later batches...
    _seed(fake_cache, "INC-5", [], description="Alert from host5: file /dev/.lxc/proc/x present (pid 1005)")
    again = api_test_client.post("/mitre/backfill?days=30&limit=100").json()
    assert again["processed"] == 1 and again["llm_calls"] == 0 and again["cache_hits"] == 1 and again["tagged"] == 1
    # ...and force re-asks once per distinct event, including the "no evidence" ones,
    # but only those checked before the caller's cutoff -- and never without one.
    assert api_test_client.post("/mitre/backfill?force=1").status_code == 400
    cutoff = quote(datetime.now(UTC).isoformat())
    forced = api_test_client.post(f"/mitre/backfill?days=30&limit=100&force=1&before={cutoff}").json()
    # Everything the AI answered before the cutoff (5 tagged twins + INC-9) is re-evaluated: 2 kinds, 2 calls.
    assert forced["pending_before"] == 6 and forced["distinct_events"] == 2 and forced["llm_calls"] == 2
    assert {r["id"] for r in forced["results"]} == {"INC-1", "INC-2", "INC-3", "INC-4", "INC-5", "INC-9"}
    # Same cutoff again: INC-9 was re-checked after it, so a looping caller cannot pay for it twice...
    again = api_test_client.post(f"/mitre/backfill?days=30&limit=100&force=1&before={cutoff}").json()
    assert again["pending_before"] == 0 and again["llm_calls"] == 0
    # ...and a twin that shows up in a later batch of the same run reuses the run's own answer.
    _seed(fake_cache, "INC-6", [], description="Alert from host6: file /dev/.lxc/proc/x present (pid 1006)")
    batch = api_test_client.post(f"/mitre/backfill?days=30&limit=100&force=1&before={cutoff}").json()
    assert batch["processed"] == 1 and batch["llm_calls"] == 0 and batch["cache_hits"] == 1
    # A later cutoff re-evaluates what the AI tagged too (INC-1..5, one kind, one call) -- never the source's own.
    _seed(fake_cache, "INC-SRC", ["T1485"])
    later = quote(datetime.now(UTC).isoformat())
    redo = api_test_client.post(f"/mitre/backfill?days=30&limit=100&force=1&before={later}").json()
    assert redo["pending_before"] == 6 and redo["distinct_events"] == 2 and redo["llm_calls"] == 2
    assert asyncio.run(fake_cache.get_json("incident:INC-SRC"))["mitre_techniques"] == ["T1485"]


def test_a_failing_call_is_reported_and_stays_pending(api_test_client, fake_cache, fake_config_service, monkeypatch):
    _enable_llm(fake_config_service)
    _seed(fake_cache, "INC-1", [])

    async def boom(self, prompt):
        raise TimeoutError("slow")

    monkeypatch.setattr(LLMClient, "generate_strict", boom)
    body = api_test_client.post("/mitre/backfill").json()
    assert body["failed"] == 1 and body["remaining"] == 1 and "slow" in body["results"][0]["detail"]
    assert "mitre_techniques_source" not in asyncio.run(fake_cache.get_json("incident:INC-1"))
