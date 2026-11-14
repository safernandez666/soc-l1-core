"""Tests for api/main.py: health, generic /config, and the incident
approve/reject state machine ported from the fork (minus auth/audit-log,
per the user-decided ruling -- see api/main.py's module docstring).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app
from core.constants import QUEUE_EXECUTION, TTL_INCIDENT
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

    resp = api_test_client.post("/config/widget-prefs", json={"name": "Acme SOC"})
    assert resp.status_code == 200
    assert resp.json() == {"key": "widget-prefs", "value": {"name": "Acme SOC"}}

    resp = api_test_client.get("/config")
    assert resp.json() == {"widget-prefs": {"name": "Acme SOC"}}


def test_config_set_rejects_non_object_body(api_test_client):
    resp = api_test_client.post("/config/widget-prefs", json=["not", "an", "object"])
    assert resp.status_code == 400


def test_config_get_is_unauthenticated_even_when_api_key_is_set(
    fake_broker, fake_cache, fake_config_service, auth_config_basic, auth_headers
):
    """Fix (UX audit finding 3): GET /config must work with no API key
    header even when SOC_L1_API_KEY is configured -- api/static/config.html
    has no way to supply that header, so requiring it broke the page
    entirely. POST /config/{key} must still require the key unchanged."""
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        api_key="s3cret-key",
        auth_config=auth_config_basic,
    )
    client = TestClient(app, headers=auth_headers)

    resp = client.get("/config")
    assert resp.status_code == 200
    assert resp.json() == {}

    resp = client.post("/config/widget-prefs", json={"name": "Acme SOC"})
    assert resp.status_code == 401

    resp = client.post(
        "/config/widget-prefs",
        json={"name": "Acme SOC"},
        headers={"X-SOC-L1-API-KEY": "s3cret-key"},
    )
    assert resp.status_code == 200

    resp = client.get("/config")
    assert resp.status_code == 200
    assert resp.json() == {"widget-prefs": {"name": "Acme SOC"}}


def test_config_cannot_bypass_the_disable_last_connector_guard(api_test_client, enable_plugin):
    """Fix round 1 (reviewer finding 1): POST /config/{key} must not be able
    to flip a plugin's enabled state -- that would let a caller route
    around marketplace.py's 409 "last enabled connector" guard entirely.
    """
    enable_plugin("wazuh")  # the only enabled connector-type plugin

    resp = api_test_client.post("/config/plugin_enabled:wazuh", json={"enabled": False})
    assert resp.status_code == 403

    # The attempted bypass must not have taken effect.
    plugins = api_test_client.get("/plugins").json()
    wazuh_entry = next(p for p in plugins if p["id"] == "wazuh")
    assert wazuh_entry["enabled"] is True

    # The real route's guard is still the only way to (attempt to) disable it.
    resp = api_test_client.post("/plugins/wazuh/disable")
    assert resp.status_code == 409


def test_config_get_never_exposes_a_plugin_secret(api_test_client):
    """Fix round 1 (reviewer finding 1): GET /config must never return a
    plugin's cleartext secret, whether or not the generic config namespace
    has its own redaction -- the safest fix is that plugin-state keys never
    appear there at all.
    """
    resp = api_test_client.post(
        "/plugins/wazuh/config",
        json={"url": "https://wazuh.example.local", "user": "api", "password": "TOPSECRET"},
    )
    assert resp.status_code == 200

    # The real route redacts it correctly.
    assert "TOPSECRET" not in api_test_client.get("/plugins/wazuh/config").text

    # The generic namespace must not leak it either -- nor even show the key.
    resp = api_test_client.get("/config")
    assert resp.status_code == 200
    assert "TOPSECRET" not in resp.text
    assert "plugin_config:wazuh" not in resp.json()


def test_config_rejects_direct_write_to_a_plugin_config_key(api_test_client):
    resp = api_test_client.post(
        "/config/plugin_config:wazuh", json={"password": "sneaky-bypass"}
    )
    assert resp.status_code == 403


def test_config_rejects_direct_write_to_the_guardrails_key(api_test_client):
    """Fix round 2 (reviewer finding 1): the generic /config namespace must
    not be able to touch agents.guardrails.GUARDRAILS_KEY either -- same
    reservation as plugin_enabled:*/plugin_config:*, for the same reason
    (it would bypass every validation api/guardrails.py applies, and a
    "block" rule wiped this way silently stops firing)."""
    created = api_test_client.post(
        "/guardrails",
        json={"name": "Nunca deshabilitar cuentas privilegiadas", "effect": "block"},
    ).json()

    resp = api_test_client.post("/config/guardrails", json={"rules": []})
    assert resp.status_code == 403

    # The attempted wipe must not have taken effect.
    assert [r["id"] for r in api_test_client.get("/guardrails").json()] == [created["id"]]

    # The generic namespace must not echo the rule list back either.
    resp = api_test_client.get("/config")
    assert resp.status_code == 200
    assert "guardrails" not in resp.json()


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


def test_approve_is_authorized_by_the_session_even_when_an_api_key_is_configured(
    fake_broker, fake_cache, fake_config_service, auth_config_basic, auth_headers
):
    """Regression: with SOC_L1_API_KEY set (as the lab does) every approve/
    reject from the browser answered 401 "Invalid or missing API key" --
    the session middleware had already authenticated the operator, and a
    browser can never present the machine key. The session is the
    authorization; the actor recorded is the session's real username, not
    a spoofable X-SOC-L1-ACTOR header."""
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        api_key="s3cret-key",
        auth_config=auth_config_basic,
    )
    client = TestClient(app, headers=auth_headers)
    asyncio.run(fake_cache.set_json("incident:INC-4", _pending_incident("INC-4")))

    resp = client.post("/incidents/INC-4/approve", headers={"X-SOC-L1-ACTOR": "mallory"})
    assert resp.status_code == 200
    stored = asyncio.run(fake_cache.get_json("incident:INC-4"))
    approved_by = {a.get("approved_by") for a in stored["actions_executed"] if a.get("approved_by")}
    assert approved_by and "mallory" not in approved_by
    assert approved_by == {auth_config_basic["ui_username"]} if "ui_username" in auth_config_basic else True

    # /config writes keep the machine key gate.
    assert client.post("/config/some_key", json={"value": 1}).status_code == 401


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


# ---------------------------------------------------------------------------
# /incidents/{id}/resolve  -- move a handled incident out of in_progress
# ---------------------------------------------------------------------------


def test_resolve_moves_incident_to_a_handled_state(api_test_client, fake_cache):
    inc = _pending_incident("INC-R1")
    inc["status"] = "in_progress"
    asyncio.run(fake_cache.set_json("incident:INC-R1", inc))

    resp = api_test_client.post("/incidents/INC-R1/resolve", json={"status": "resolved"})
    assert resp.status_code == 200
    assert resp.json() == {"status": "resolved", "incident_id": "INC-R1"}

    stored = asyncio.run(fake_cache.get_json("incident:INC-R1"))
    assert stored["status"] == "resolved"
    # Actions are left exactly as they were (unlike /reject).
    by_type = {a["action"]["action_type"]: a["status"] for a in stored["actions_executed"]}
    assert "rejected" not in by_type.values()
    # The transition is on the timeline.
    assert stored["execution_log"][-1]["event"] == "incident_resolved"
    assert stored["execution_log"][-1]["to_status"] == "resolved"


def test_resolve_rejects_an_invalid_target_status(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-R2", _pending_incident("INC-R2")))
    resp = api_test_client.post("/incidents/INC-R2/resolve", json={"status": "closed"})
    assert resp.status_code == 400


def test_resolve_missing_incident_404(api_test_client):
    resp = api_test_client.post("/incidents/nope/resolve", json={"status": "resolved"})
    assert resp.status_code == 404


def test_handled_incident_is_not_flagged_pending(api_test_client, fake_cache):
    # Regression: a resolved/contained incident with a leftover pending action
    # used to still show "Pendiente" in the queue and inflate the bell.
    for status in ("resolved", "contained"):
        inc = _pending_incident(f"INC-H-{status}")
        inc["status"] = status
        asyncio.run(fake_cache.set_json(f"incident:INC-H-{status}", inc))
        assert api_test_client.get(f"/incidents/INC-H-{status}").json()["has_pending_approval"] is False
        row = next(r for r in api_test_client.get("/incidents").json() if r["id"] == f"INC-H-{status}")
        assert row["has_pending_approval"] is False


# ---------------------------------------------------------------------------
# I4: approve/reject must persist with the incident TTL, not the 1-hour default
# ---------------------------------------------------------------------------


def test_approve_persists_with_the_incident_ttl(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-TTL-1", _pending_incident("INC-TTL-1")))

    resp = api_test_client.post("/incidents/INC-TTL-1/approve")
    assert resp.status_code == 200
    assert fake_cache.ttls["incident:INC-TTL-1"] == TTL_INCIDENT


def test_reject_persists_with_the_incident_ttl(api_test_client, fake_cache):
    asyncio.run(fake_cache.set_json("incident:INC-TTL-2", _pending_incident("INC-TTL-2")))

    resp = api_test_client.post("/incidents/INC-TTL-2/reject")
    assert resp.status_code == 200
    assert fake_cache.ttls["incident:INC-TTL-2"] == TTL_INCIDENT
