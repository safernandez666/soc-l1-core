"""Tests for the guardrail rule CRUD API (``api/guardrails.py``) and its UI page.

The evaluator and its two enforcement points are tested in
``tests/test_guardrails.py``; this file only covers the HTTP surface the
``api/static/guardrails.html`` page drives.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from agents.guardrails import GUARDRAILS_KEY
from api.guardrails import (
    DEFAULT_PRIVILEGED_ACCOUNTS_RULE,
    DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID,
    ensure_default_guardrails,
)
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


def test_a_rule_can_reference_protection_lists(api_test_client: TestClient):
    """A rule can carry ``account_lists``/``ip_lists`` (ids of named entity
    lists); they round-trip through create and show up on the stored rule."""
    created = _create(
        api_test_client,
        name="No tocar las joyas de la corona",
        action_types=["block_ip"],
        categories=[],
        min_priority=None,
        min_risk_score=None,
        account_lists=["admins", "admins"],  # de-dup is not required; stored as sent minus blanks
        ip_lists=["crown-jewels"],
    )
    assert created["account_lists"] == ["admins", "admins"]
    assert created["ip_lists"] == ["crown-jewels"]
    # Absent -> empty lists, never missing keys (the engine reads them directly).
    plain = _create(api_test_client, name="sin listas")
    assert plain["account_lists"] == [] and plain["ip_lists"] == []
    # A blank list id is refused rather than stored as an unmatchable entry.
    bad = api_test_client.post("/guardrails", json={"name": "x", "effect": "block", "ip_lists": ["  "]})
    assert bad.status_code == 422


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
    fake_broker, fake_cache, fake_config_service, auth_config_basic, auth_headers
):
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

    assert client.get("/guardrails").status_code == 200
    # Sanity check the contrast: POST /config/{key} DOES require it on the
    # same app (GET /config became unauthenticated-read separately -- see
    # api/main.py's get_config docstring -- so it's no longer a valid
    # contrast case here).
    assert client.post("/config/branding", json={"name": "x"}).status_code == 401


# ---------------------------------------------------------------------------
# The one seeded default rule (production startup only)
# ---------------------------------------------------------------------------


def test_create_app_does_not_seed_any_rule(api_test_client: TestClient):
    """The seed call lives in ``api/main.py``'s PRODUCTION lifespan, never in
    ``create_app`` -- which is also what builds the app this suite drives
    (``tests/conftest.py``'s ``api_app``). A test app must start from zero
    rules, so no fixture or assertion anywhere inherits a surprise rule."""
    assert api_test_client.get("/guardrails").json() == []


@pytest.mark.asyncio
async def test_ensure_default_guardrails_seeds_the_privileged_account_block(fake_config_service):
    seeded = await ensure_default_guardrails(fake_config_service)
    assert seeded is not None
    assert seeded["id"] == DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID
    assert seeded["name"] == "No tocar cuentas privilegiadas"
    assert seeded["action_types"] == ["disable_user", "reset_password"]
    assert seeded["sam_account_names"] == ["admin", "administrator", "krbtgt"]
    assert seeded["effect"] == "block"
    assert seeded["enabled"] is True
    # Stored under the single key the evaluator reads live, in the same shape
    # an operator-created rule has.
    assert stored_rules(fake_config_service) == [seeded]


@pytest.mark.asyncio
async def test_a_second_ensure_default_guardrails_call_does_not_duplicate_the_rule(
    fake_config_service,
):
    """Idempotent across restarts: the check is "does a rule with the stable
    id exist?", which is exactly why the id is not a fresh uuid4."""
    first = await ensure_default_guardrails(fake_config_service)
    assert await ensure_default_guardrails(fake_config_service) is None
    assert await ensure_default_guardrails(fake_config_service) is None
    assert stored_rules(fake_config_service) == [first]


@pytest.mark.asyncio
async def test_ensure_default_guardrails_does_not_resurrect_an_operators_edits(
    fake_config_service,
):
    """A later restart must respect what the operator did to the rule: a
    disabled default stays disabled, a renamed/narrowed one keeps its edits.
    The rule is still there under its id, and the seed never writes over an
    existing one."""
    await ensure_default_guardrails(fake_config_service)
    rules = stored_rules(fake_config_service)
    rules[0]["enabled"] = False
    rules[0]["name"] = "Editada por el operador"
    rules[0]["sam_account_names"] = ["krbtgt"]
    await fake_config_service.set(GUARDRAILS_KEY, {"rules": rules})

    assert await ensure_default_guardrails(fake_config_service) is None
    after = stored_rules(fake_config_service)
    assert len(after) == 1
    assert after[0]["enabled"] is False
    assert after[0]["name"] == "Editada por el operador"
    assert after[0]["sam_account_names"] == ["krbtgt"]


@pytest.mark.asyncio
async def test_ensure_default_guardrails_recreates_the_rule_after_a_delete(fake_config_service):
    """The documented delete-vs-recreate decision: DELETING the default does
    bring it back on the next startup (a safety floor's asymmetric failure
    modes -- one click to disable again vs. nobody noticing it is gone),
    while DISABLING it is the durable, respected way to opt out. See
    ``api.guardrails.ensure_default_guardrails``'s docstring."""
    await ensure_default_guardrails(fake_config_service)
    # What ``DELETE /guardrails/{rule_id}`` leaves behind (that route is
    # covered by its own tests above; this one is about what the NEXT
    # startup then does).
    await fake_config_service.set(GUARDRAILS_KEY, {"rules": []})

    recreated = await ensure_default_guardrails(fake_config_service)
    assert recreated is not None
    assert recreated["id"] == DEFAULT_PRIVILEGED_ACCOUNTS_RULE_ID
    assert recreated["enabled"] is True


def test_the_default_rules_accounts_are_a_free_text_list_the_api_accepts(
    api_test_client: TestClient,
):
    """The seeded rule is not a privileged shape the CRUD API could not have
    produced: posting the identical body through ``POST /guardrails`` works,
    so the UI can edit/recreate it like any other rule."""
    created = _create(
        api_test_client,
        name=DEFAULT_PRIVILEGED_ACCOUNTS_RULE["name"],
        action_types=DEFAULT_PRIVILEGED_ACCOUNTS_RULE["action_types"],
        categories=[],
        sam_account_names=DEFAULT_PRIVILEGED_ACCOUNTS_RULE["sam_account_names"],
        min_priority=None,
        min_risk_score=None,
        effect=DEFAULT_PRIVILEGED_ACCOUNTS_RULE["effect"],
    )
    assert {k: v for k, v in created.items() if k != "id"} == {
        k: v for k, v in DEFAULT_PRIVILEGED_ACCOUNTS_RULE.items() if k != "id"
    }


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
