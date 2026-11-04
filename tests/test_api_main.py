"""Tests for api/main.py: health, generic /config, and the incident
approve/reject state machine ported from the fork (minus auth/audit-log,
per the user-decided ruling -- see api/main.py's module docstring).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app
from core.constants import QUEUE_EXECUTION
from plugins.registry import load_registry


def _pending_incident(incident_id: str = "INC-1") -> dict:
    return {
        "id": incident_id,
        "status": "open",
        "actions_executed": [
            {"action": {"action_type": "block_ip"}, "status": "pending_approval"},
            {"action": {"action_type": "disable_user"}, "status": "pending_approval"},
            {"action": {"action_type": "notify"}, "status": "success"},
        ],
    }


# ---------------------------------------------------------------------------
# /health, /config
# ---------------------------------------------------------------------------


def test_health_reports_degraded_with_disconnected_fakes(api_test_client):
    resp = api_test_client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "degraded"
    assert set(body["checks"].keys()) == {"redis", "rabbitmq", "postgres"}


def test_config_get_all_then_set_one_key_round_trips(api_test_client):
    resp = api_test_client.get("/config")
    assert resp.status_code == 200
    assert resp.json() == {}

    resp = api_test_client.post("/config/branding", json={"name": "Acme SOC"})
    assert resp.status_code == 200
    assert resp.json() == {"key": "branding", "value": {"name": "Acme SOC"}}

    resp = api_test_client.get("/config")
    assert resp.json() == {"branding": {"name": "Acme SOC"}}


def test_config_set_rejects_non_object_body(api_test_client):
    resp = api_test_client.post("/config/branding", json=["not", "an", "object"])
    assert resp.status_code == 400


# ---------------------------------------------------------------------------
# /incidents/{id}/approve
# ---------------------------------------------------------------------------


def test_approve_all_approves_every_pending_action_and_requeues(api_test_client, fake_cache, fake_broker):
    asyncio.run(fake_cache.set_json("incident:INC-1", _pending_incident()))

    resp = api_test_client.post("/incidents/INC-1/approve")
    assert resp.status_code == 200
    body = resp.json()
    assert body["count"] == 2
    assert set(body["approved"]) == {"block_ip", "disable_user"}
    assert body["rejected_count"] == 0

    stored = asyncio.run(fake_cache.get_json("incident:INC-1"))
    assert all(a["status"] in ("approved", "success") for a in stored["actions_executed"])

    assert len(fake_broker.published[QUEUE_EXECUTION]) == 1
    assert fake_broker.published[QUEUE_EXECUTION][0]["id"] == "INC-1"


def test_approve_checklist_rejects_unselected_pending_actions(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-2", _pending_incident("INC-2")))

    resp = api_test_client.post("/incidents/INC-2/approve", json={"selected": [0]})
    assert resp.status_code == 200
    body = resp.json()
    assert body["approved"] == ["block_ip"]
    assert body["rejected"] == ["disable_user"]

    stored = asyncio.run(fake_cache.get_json("incident:INC-2"))
    by_type = {a["action"]["action_type"]: a["status"] for a in stored["actions_executed"]}
    assert by_type["block_ip"] == "approved"
    assert by_type["disable_user"] == "rejected"
    assert by_type["notify"] == "success"  # untouched, not re-run


def test_approve_single_action_index_leaves_others_pending(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-3", _pending_incident("INC-3")))

    resp = api_test_client.post("/incidents/INC-3/approve?action_index=1")
    assert resp.status_code == 200
    assert resp.json()["approved"] == ["disable_user"]

    stored = asyncio.run(fake_cache.get_json("incident:INC-3"))
    by_type = {a["action"]["action_type"]: a["status"] for a in stored["actions_executed"]}
    assert by_type["disable_user"] == "approved"
    assert by_type["block_ip"] == "pending_approval"  # untouched


def test_approve_missing_incident_404(api_test_client):
    resp = api_test_client.post("/incidents/does-not-exist/approve")
    assert resp.status_code == 404


def test_approve_requires_api_key_when_configured(fake_broker, fake_cache, fake_config_service):

    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        api_key="s3cret-key",
    )
    client = TestClient(app)
    asyncio.run(fake_cache.set_json("incident:INC-4", _pending_incident("INC-4")))

    resp = client.post("/incidents/INC-4/approve")
    assert resp.status_code == 401

    resp = client.post(
        "/incidents/INC-4/approve", headers={"X-SOC-L1-API-KEY": "s3cret-key"}
    )
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# /incidents/{id}/reject
# ---------------------------------------------------------------------------


def test_reject_closes_incident_and_rejects_pending_actions(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-5", _pending_incident("INC-5")))

    resp = api_test_client.post("/incidents/INC-5/reject", json={"reason": "false positive"})
    assert resp.status_code == 200
    assert resp.json() == {"status": "rejected", "incident_id": "INC-5"}

    stored = asyncio.run(fake_cache.get_json("incident:INC-5"))
    assert stored["status"] == "closed"
    assert stored["closure_reason"] == "false positive"
    by_type = {a["action"]["action_type"]: a["status"] for a in stored["actions_executed"]}
    assert by_type["block_ip"] == "rejected"
    assert by_type["disable_user"] == "rejected"
    assert by_type["notify"] == "success"  # untouched


def test_reject_missing_incident_404(api_test_client):
    resp = api_test_client.post("/incidents/does-not-exist/reject")
    assert resp.status_code == 404
