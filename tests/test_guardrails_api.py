"""Tests for the guardrail rule CRUD API (``api/guardrails.py``) and its UI page.

The evaluator and its two enforcement points are tested in
``tests/test_guardrails.py``; this file only covers the HTTP surface the
``api/static/guardrails.html`` page drives.
"""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from agents.guardrails import GUARDRAILS_KEY
from api.main import create_app
from plugins.registry import load_registry


def stored_rules(fake_config_service) -> list[dict]:
    """The rules the fake config service holds, read synchronously.

    ``FakeConfigService`` is a plain in-memory dict behind async methods, so
    a sync test can look straight at ``.store`` instead of needing an event
    loop just to assert on persistence.
    """
    return (fake_config_service.store.get(GUARDRAILS_KEY) or {}).get("rules", [])


def _create(client: TestClient, **overrides) -> dict:
    body = {
        "name": "Nunca deshabilitar cuentas privilegiadas",
        "action_types": ["disable_user"],
        "categories": ["brute_force"],
        "min_priority": "high",
        "min_risk_score": 90,
        "effect": "block",
    }
    body.update(overrides)
    resp = client.post("/guardrails", json=body)
    assert resp.status_code == 200, resp.text
    return resp.json()


# ---------------------------------------------------------------------------
# CRUD round-trip
# ---------------------------------------------------------------------------


def test_guardrails_list_is_empty_by_default(api_test_client: TestClient):
    resp = api_test_client.get("/guardrails")
    assert resp.status_code == 200
    assert resp.json() == []


def test_create_assigns_a_server_generated_id_and_defaults_to_enabled(
    api_test_client: TestClient, fake_config_service
):
    created = _create(api_test_client)
    assert created["id"]
    assert created["enabled"] is True
    assert created["name"] == "Nunca deshabilitar cuentas privilegiadas"
    assert created["action_types"] == ["disable_user"]
    assert created["categories"] == ["brute_force"]
    assert created["min_priority"] == "high"
    assert created["min_risk_score"] == 90
    assert created["effect"] == "block"

    # Stored under the single key the evaluator reads live -- not in some
    # second, API-only location.
    stored = stored_rules(fake_config_service)
    assert [r["id"] for r in stored] == [created["id"]]


def test_a_clients_id_is_ignored_the_server_generates_it(api_test_client: TestClient):
    created = _create(api_test_client, id="attacker-chosen-id")
    assert created["id"] != "attacker-chosen-id"


def test_created_rules_are_listed(api_test_client: TestClient):
    first = _create(api_test_client, name="Regla A")
    second = _create(api_test_client, name="Regla B", effect="require_approval")
    listed = api_test_client.get("/guardrails").json()
    assert [r["id"] for r in listed] == [first["id"], second["id"]]
    assert [r["name"] for r in listed] == ["Regla A", "Regla B"]


def test_patch_toggles_enabled_without_touching_other_fields(api_test_client: TestClient):
    created = _create(api_test_client)
    resp = api_test_client.patch(f"/guardrails/{created['id']}", json={"enabled": False})
    assert resp.status_code == 200, resp.text
    patched = resp.json()
    assert patched["enabled"] is False
    assert patched["name"] == created["name"]
    assert patched["action_types"] == created["action_types"]
    assert patched["min_risk_score"] == created["min_risk_score"]
    assert patched["effect"] == created["effect"]

    assert api_test_client.get("/guardrails").json()[0]["enabled"] is False


def test_patch_can_edit_any_field_and_clear_an_optional_one(api_test_client: TestClient):
    created = _create(api_test_client)
    resp = api_test_client.patch(
        f"/guardrails/{created['id']}",
        json={
            "name": "Renombrada",
            "action_types": ["block_ip", "isolate_host"],
            "categories": [],
            "min_priority": None,
            "min_risk_score": None,
            "effect": "require_approval",
        },
    )
    assert resp.status_code == 200, resp.text
    patched = resp.json()
    assert patched["id"] == created["id"]
    assert patched["name"] == "Renombrada"
    assert patched["action_types"] == ["block_ip", "isolate_host"]
    assert patched["categories"] == []
    assert patched["min_priority"] is None
    assert patched["min_risk_score"] is None
    assert patched["effect"] == "require_approval"


def test_patch_on_a_missing_id_is_404(api_test_client: TestClient):
    _create(api_test_client)
    resp = api_test_client.patch("/guardrails/does-not-exist", json={"enabled": False})
    assert resp.status_code == 404


def test_delete_removes_only_that_rule(api_test_client: TestClient):
    keep = _create(api_test_client, name="Se queda")
    drop = _create(api_test_client, name="Se borra")
    resp = api_test_client.delete(f"/guardrails/{drop['id']}")
    assert resp.status_code == 200, resp.text
    assert [r["id"] for r in api_test_client.get("/guardrails").json()] == [keep["id"]]


def test_delete_on_a_missing_id_is_404(api_test_client: TestClient):
    assert api_test_client.delete("/guardrails/does-not-exist").status_code == 404


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------


def test_an_unknown_enum_value_is_rejected(api_test_client: TestClient):
    assert api_test_client.post(
        "/guardrails", json={"name": "x", "effect": "delete_everything"}
    ).status_code == 422
    assert api_test_client.post(
        "/guardrails", json={"name": "x", "effect": "block", "action_types": ["nuke_site"]}
    ).status_code == 422
    assert api_test_client.post(
        "/guardrails", json={"name": "x", "effect": "block", "categories": ["ufo"]}
    ).status_code == 422
    assert api_test_client.post(
        "/guardrails", json={"name": "x", "effect": "block", "min_priority": "apocalyptic"}
    ).status_code == 422


def test_sam_account_names_round_trip_through_create_patch_and_list(
    api_test_client: TestClient, fake_config_service
):
    """The account filter is free text (no closed enum behind it), stored
    exactly as the operator typed it -- the case-insensitive comparison is
    ``agents/guardrails.py``'s job, not the API's -- and editable like any
    other filter."""
    created = _create(api_test_client, sam_account_names=["Administrator", " krbtgt "])
    # Entries are stripped (a stored stray space would be invisible in the
    # UI) but NOT lowercased.
    assert created["sam_account_names"] == ["Administrator", "krbtgt"]
    assert stored_rules(fake_config_service)[0]["sam_account_names"] == [
        "Administrator",
        "krbtgt",
    ]
    assert api_test_client.get("/guardrails").json()[0]["sam_account_names"] == [
        "Administrator",
        "krbtgt",
    ]

    patched = api_test_client.patch(
        f"/guardrails/{created['id']}", json={"sam_account_names": ["svc-backup"]}
    )
    assert patched.status_code == 200, patched.text
    assert patched.json()["sam_account_names"] == ["svc-backup"]

    cleared = api_test_client.patch(
        f"/guardrails/{created['id']}", json={"sam_account_names": []}
    )
    assert cleared.status_code == 200, cleared.text
    assert cleared.json()["sam_account_names"] == []


def test_sam_account_names_defaults_to_an_empty_list_when_omitted(api_test_client: TestClient):
    """An omitted account filter is "any account", the same way an omitted
    ``action_types`` is "any action type" -- and the field is always present
    in the stored/returned shape, never missing."""
    resp = api_test_client.post("/guardrails", json={"name": "Sin cuentas", "effect": "block"})
    assert resp.status_code == 200, resp.text
    assert resp.json()["sam_account_names"] == []


def test_a_blank_sam_account_name_entry_is_rejected(api_test_client: TestClient):
    """A blank entry could never match anything, so it is refused at the
    edge rather than stored as a silent no-op -- the same reading
    ``_non_blank_name`` applies to the rule's name."""
    assert api_test_client.post(
        "/guardrails",
        json={"name": "x", "effect": "block", "sam_account_names": ["krbtgt", "  "]},
    ).status_code == 422
    assert api_test_client.patch(
        f"/guardrails/{_create(api_test_client)['id']}",
        json={"sam_account_names": [""]},
    ).status_code == 422


def test_a_blank_name_is_rejected(api_test_client: TestClient):
    assert api_test_client.post(
        "/guardrails", json={"name": "   ", "effect": "block"}
    ).status_code == 422


def test_an_escalate_rule_needs_a_target_priority(api_test_client: TestClient):
    """``min_priority`` is the priority an ``escalate_priority`` rule raises
    the incident TO, so such a rule without one is meaningless -- refused at
    creation (and on a patch that would produce the same state) rather than
    stored as a silent no-op."""
    resp = api_test_client.post(
        "/guardrails", json={"name": "Escalar a nada", "effect": "escalate_priority"}
    )
    assert resp.status_code == 400
    assert "min_priority" in resp.text

    ok = _create(api_test_client, effect="escalate_priority", min_priority="critical")
    assert api_test_client.patch(
        f"/guardrails/{ok['id']}", json={"min_priority": None}
    ).status_code == 400
    assert api_test_client.patch(
        f"/guardrails/{ok['id']}", json={"effect": "block", "min_priority": None}
    ).status_code == 200


# ---------------------------------------------------------------------------
# API-key gating: matches the existing router convention (see api/guardrails.py's
# module docstring and api/incidents.py's, which documents the same reading).
# ---------------------------------------------------------------------------


def test_guardrails_routes_do_not_require_api_key_matching_the_other_routers(
    fake_broker, fake_cache, fake_config_service
):
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        api_key="s3cret-key",
    )
    client = TestClient(app)

    assert client.get("/guardrails").status_code == 200
    # Sanity check the contrast: /config DOES require it on the same app.
    assert client.get("/config").status_code == 401


# ---------------------------------------------------------------------------
# Static page smoke test (mirrors tests/test_static_pages_served.py)
# ---------------------------------------------------------------------------


def test_guardrails_page_served(api_test_client: TestClient):
    resp = api_test_client.get("/static/guardrails.html")
    assert resp.status_code == 200
    assert "/guardrails" in resp.text


def test_guardrails_page_offers_the_protected_accounts_field(api_test_client: TestClient):
    """The account filter is reachable from the UI -- both as a form input
    and in the payload the page POSTs -- so a rule an operator needs cannot
    be API-only."""
    page = api_test_client.get("/static/guardrails.html").text
    assert 'id="grSamAccountNames"' in page
    assert "sam_account_names" in page
