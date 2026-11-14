"""Tests for api/branding.py: client org name/logo, reserved-key protection,
and the public-without-a-session read the login page and sidebar need."""

from __future__ import annotations


def test_branding_defaults_to_empty_strings(api_test_client):
    resp = api_test_client.get("/auth/branding")
    assert resp.status_code == 200
    assert resp.json() == {"org_name": "", "logo_url": ""}


def test_branding_read_is_unauthenticated(unauthenticated_test_client):
    """The login page and sidebar.js need this before/without a session --
    same precedent as GET /auth/config."""
    resp = unauthenticated_test_client.get("/auth/branding")
    assert resp.status_code == 200
    assert resp.json() == {"org_name": "", "logo_url": ""}


def test_branding_save_round_trips_through_the_public_read(api_test_client):
    resp = api_test_client.post(
        "/settings/branding",
        json={"org_name": "Gilera", "logo_url": "https://gilera.com.ar/logo.png"},
    )
    assert resp.status_code == 200
    assert resp.json() == {
        "saved": True,
        "org_name": "Gilera",
        "logo_url": "https://gilera.com.ar/logo.png",
    }

    resp = api_test_client.get("/auth/branding")
    assert resp.json() == {"org_name": "Gilera", "logo_url": "https://gilera.com.ar/logo.png"}


def test_branding_save_rejects_a_non_http_logo_url(api_test_client):
    resp = api_test_client.post(
        "/settings/branding", json={"org_name": "Gilera", "logo_url": "javascript:alert(1)"}
    )
    assert resp.status_code == 400


def test_branding_save_requires_a_session(unauthenticated_test_client):
    resp = unauthenticated_test_client.post(
        "/settings/branding", json={"org_name": "Gilera", "logo_url": ""}
    )
    assert resp.status_code in (401, 503)


def test_config_cannot_read_or_write_the_branding_key_directly(api_test_client):
    """branding is reserved (api/plugin_state.BRANDING_KEY) for the same
    reason auth_settings/guardrails are: the generic /config routes apply
    no validation of their own and would bypass save_branding's checks."""
    resp = api_test_client.post("/config/branding", json={"org_name": "Someone Else"})
    assert resp.status_code == 403

    api_test_client.post("/settings/branding", json={"org_name": "Gilera", "logo_url": ""})
    resp = api_test_client.get("/config")
    assert "branding" not in resp.json()
