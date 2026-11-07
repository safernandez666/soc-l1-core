"""Profiles (admin / analyst / auditor), password login, LDAP mode and the
authentication settings API (``api/settings.py``).

The directory is a fake injected through ``AuthManager(directory_factory=)``;
OIDC discovery is monkeypatched. No network anywhere.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import create_app
from api.plugin_state import AUTH_SETTINGS_KEY
from core.auth import (
    MODE_LDAP,
    ROLE_ADMIN,
    ROLE_ANALYST,
    ROLE_AUDITOR,
    ROLE_READONLY,
    SESSION_COOKIE,
    AuthManager,
    deny_message,
    is_allowed,
    normalize_role,
)
from plugins.registry import load_registry

KEY = "profiles-test-key"
GID_ADMINS, GID_ANALYSTS, GID_AUDITORS = "g-admins", "g-analysts", "g-auditors"

OIDC_CONFIG = {
    "auth_mode": "oidc",
    "oidc_client_id": "c",
    "oidc_client_secret": "s",
    "oidc_authorize_url": "https://idp.example.test/authorize",
    "oidc_token_url": "https://idp.example.test/token",
    "oidc_group_admins": GID_ADMINS,
    "oidc_group_analysts": GID_ANALYSTS,
    "oidc_group_auditors": GID_AUDITORS,
    "session_secret": KEY,
    "api_public_url": "http://soc.example.test",
    "ui_auth_username": "local-admin",
    "ui_auth_password": "local-pass",
}

LDAP_CONFIG = {
    "auth_mode": MODE_LDAP,
    "ldap_host": "dc01.test",
    "ldap_base_dn": "DC=test",
    "ldap_bind_dn": "CN=svc,DC=test",
    "ldap_bind_password": "svc-pass",
    "ldap_group_admins": "CN=SOC-Admins,OU=Groups,DC=test",
    "ldap_group_analysts": "SOC-Analysts",
    "ldap_group_auditors": "SOC-Auditors",
    "session_secret": KEY,
    "ui_auth_username": "local-admin",
    "ui_auth_password": "local-pass",
}


class FakeDirectory:
    """Users and groups of a pretend domain; passwords are '<sam>-pw'."""

    USERS = {
        "ana": {"dn": "CN=Ana,OU=Users,DC=test", "name": "Ana Admin", "upn": "ana@test", "sam": "ana",
                "member_of": ["CN=SOC-Admins,OU=Groups,DC=test"]},
        "luis": {"dn": "CN=Luis,OU=Users,DC=test", "name": "Luis Analista", "upn": "luis@test", "sam": "luis",
                 "member_of": ["CN=Nested,OU=Groups,DC=test"]},
        "nadie": {"dn": "CN=Nadie,OU=Users,DC=test", "name": "Sin Grupo", "upn": "nadie@test", "sam": "nadie",
                  "member_of": []},
    }
    # Transitive membership: Luis is in Nested, which is in SOC-Analysts.
    GROUPS = {
        "CN=Ana,OU=Users,DC=test": [{"dn": "CN=SOC-Admins,OU=Groups,DC=test", "name": "SOC-Admins"}],
        "CN=Luis,OU=Users,DC=test": [{"dn": "CN=Nested,OU=Groups,DC=test", "name": "Nested"},
                                     {"dn": "CN=SOC-Analysts,OU=Groups,DC=test", "name": "SOC-Analysts"}],
        "CN=Nadie,OU=Users,DC=test": [],
    }
    service_ok = True

    def __init__(self, cfg):
        self.cfg = cfg

    def service_bind(self):
        if not self.service_ok or self.cfg.get("ldap_bind_password") != "svc-pass":
            raise RuntimeError("Bind failed: invalidCredentials")
        return "Fake AD"

    def find_user(self, username):
        self.service_bind()
        return self.USERS.get(username)

    def check_password(self, user_dn, password):
        sam = user_dn.split(",")[0].split("=")[1].lower()
        return password == f"{sam}-pw"

    def groups_of(self, user_dn, direct):
        return self.GROUPS.get(user_dn, [])


def _app(auth_config, fake_cache, fake_broker, fake_config_service):
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(redis_client=fake_cache, broker_client=fake_broker, config_service=fake_config_service,
                     plugin_registry=registry, auth_config=auth_config)
    app.state.auth_manager = AuthManager(auth_config, directory_factory=FakeDirectory)
    return app


def _session_client(app, role):
    token = app.state.auth_manager.make_session_token({"preferred_username": "x@test", "name": "X"}, role)
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE, token)
    return client


# ---------------------------------------------------------------------------
# The matrix
# ---------------------------------------------------------------------------


def test_role_normalization_keeps_legacy_readonly_and_fails_to_least_privilege():
    assert normalize_role(ROLE_READONLY) == ROLE_AUDITOR
    assert normalize_role("ADMIN") == ROLE_ADMIN
    assert normalize_role("something-else") == ROLE_AUDITOR
    assert normalize_role(None) == ROLE_AUDITOR


@pytest.mark.parametrize("role,method,path,expected", [
    (ROLE_AUDITOR, "GET", "/plugins", True),
    (ROLE_AUDITOR, "POST", "/incidents/INC-1/approve", False),
    (ROLE_ANALYST, "GET", "/settings/auth", True),  # the middleware adds the admin-only read rule
    (ROLE_ANALYST, "POST", "/incidents/INC-1/approve", True),
    (ROLE_ANALYST, "POST", "/incidents/INC-1/reject", True),
    (ROLE_ANALYST, "POST", "/plugins/wazuh/enable", False),
    (ROLE_ANALYST, "DELETE", "/guardrails/1", False),
    (ROLE_ANALYST, "POST", "/settings/auth", False),
    (ROLE_ADMIN, "POST", "/settings/auth", True),
    ("readonly", "POST", "/incidents/INC-1/approve", False),
])
def test_is_allowed_matrix(role, method, path, expected):
    assert is_allowed(role, method, path) is expected


def test_deny_message_names_the_profile():
    assert "Analista" in deny_message(ROLE_ANALYST)
    assert "Auditor" in deny_message(ROLE_AUDITOR)


# ---------------------------------------------------------------------------
# Gating by profile, end to end
# ---------------------------------------------------------------------------


def test_an_analyst_can_decide_on_incidents_but_not_configure(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _session_client(app, ROLE_ANALYST)
    # reads everywhere
    assert client.get("/plugins").status_code == 200
    # incident decision reaches the handler (404: no such incident) instead of 403
    assert client.post("/incidents/INC-NOPE/approve").status_code == 404
    # configuration is refused, with the profile named
    resp = client.post("/plugins/wazuh/enable")
    assert resp.status_code == 403 and "Analista" in resp.json()["detail"]
    # settings are not even readable
    assert client.get("/settings/auth").status_code == 403


def test_an_auditor_reads_everything_and_changes_nothing(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _session_client(app, ROLE_AUDITOR)
    assert client.get("/incidents").status_code == 200
    assert client.post("/incidents/INC-NOPE/approve").status_code == 403
    assert client.get("/settings/auth").status_code == 403


def test_oidc_groups_map_to_the_three_profiles():
    mgr = AuthManager(OIDC_CONFIG)
    assert mgr.resolve_role({"groups": [GID_ADMINS, GID_AUDITORS]}) == (ROLE_ADMIN, None)  # highest wins
    assert mgr.resolve_role({"groups": [GID_ANALYSTS]}) == (ROLE_ANALYST, None)
    assert mgr.resolve_role({"groups": [GID_AUDITORS]}) == (ROLE_AUDITOR, None)
    assert mgr.resolve_role({"groups": ["other"]})[0] is None


def test_auth_me_exposes_the_profile_and_permissions(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    body = _session_client(app, ROLE_ANALYST).get("/auth/me").json()
    assert body["user"]["role"] == ROLE_ANALYST
    assert body["profile"]["label"] == "Analista"
    assert body["profile"]["permissions"] == {"can_approve": True, "can_configure": False}
    body = _session_client(app, ROLE_READONLY).get("/auth/me").json()
    assert body["user"]["role"] == ROLE_AUDITOR  # legacy cookie normalized
    assert body["profile"]["permissions"] == {"can_approve": False, "can_configure": False}


# ---------------------------------------------------------------------------
# Password login: local account (break-glass) and LDAP
# ---------------------------------------------------------------------------


def test_the_local_account_is_a_break_glass_in_oidc_mode(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = TestClient(app)
    resp = client.post("/auth/login", json={"username": "local-admin", "password": "local-pass"})
    assert resp.status_code == 200 and resp.json()["user"]["role"] == ROLE_ADMIN
    assert SESSION_COOKIE in resp.cookies
    assert client.get("/plugins").status_code == 200  # the cookie now authenticates
    assert client.post("/auth/login", json={"username": "local-admin", "password": "nope"}).status_code == 401
    assert client.get("/auth/config").json()["password_login"] is True


def test_ldap_login_binds_as_the_user_and_maps_nested_groups(fake_cache, fake_broker, fake_config_service):
    app = _app(LDAP_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = TestClient(app)
    ana = client.post("/auth/login", json={"username": "ana", "password": "ana-pw"}).json()["user"]
    assert ana == {"username": "ana@test", "name": "Ana Admin", "role": ROLE_ADMIN}
    luis = TestClient(app).post("/auth/login", json={"username": "luis", "password": "luis-pw"}).json()["user"]
    assert luis["role"] == ROLE_ANALYST  # via the nested group
    assert TestClient(app).post("/auth/login", json={"username": "ana", "password": "wrong"}).status_code == 401
    denied = TestClient(app).post("/auth/login", json={"username": "nadie", "password": "nadie-pw"})
    assert denied.status_code == 403 and denied.json()["detail"] == "nogroup"
    # Unknown user and wrong password look the same from outside.
    assert TestClient(app).post("/auth/login", json={"username": "ghost", "password": "x"}).status_code == 401


def test_a_browser_in_ldap_mode_is_sent_to_the_login_page(fake_cache, fake_broker, fake_config_service):
    app = _app(LDAP_CONFIG, fake_cache, fake_broker, fake_config_service)
    resp = TestClient(app).get("/static/dashboard.html", headers={"accept": "text/html"}, follow_redirects=False)
    assert resp.status_code == 302 and resp.headers["location"] == "/static/login.html"


# ---------------------------------------------------------------------------
# Settings API
# ---------------------------------------------------------------------------


def _admin_client(app):
    return _session_client(app, ROLE_ADMIN)


def test_settings_get_masks_secrets_and_describes_the_form(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    body = _admin_client(app).get("/settings/auth").json()
    assert body["config"]["oidc_client_secret"] == "********"
    assert body["config"]["ui_auth_password"] == "********"
    assert body["config"]["oidc_client_id"] == "c"
    assert {f["key"] for f in body["schema"]} >= {"auth_mode", "oidc_issuer", "ldap_host", "ldap_group_analysts"}
    assert set(body["providers"]) == {"entra", "okta", "adfs", "generic"}
    assert [r["id"] for r in body["roles"]] == [ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR]
    assert body["basic_break_glass"] is True


def test_settings_test_ldap_reports_the_profile_a_user_would_get(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _admin_client(app)
    resp = client.post("/settings/auth/test", json={**LDAP_CONFIG, "test_username": "luis", "test_password": "luis-pw"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["success"] is True and "Analista" in body["detail"] and "Fake AD" in body["detail"]
    bad = client.post("/settings/auth/test", json={**LDAP_CONFIG, "ldap_bind_password": "wrong"}).json()
    assert bad["success"] is False and "invalidCredentials" in bad["detail"]


def test_settings_save_refuses_a_failing_configuration_and_keeps_the_current_one(
    fake_cache, fake_broker, fake_config_service
):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _admin_client(app)
    before = app.state.auth_manager
    resp = client.post("/settings/auth", json={**LDAP_CONFIG, "ldap_bind_password": "wrong"})
    assert resp.status_code == 409 and "la prueba falló" in resp.json()["detail"]
    assert app.state.auth_manager is before
    # The admin's own session still works -- nothing was swapped.
    assert client.get("/plugins").status_code == 200


def test_settings_save_applies_live_and_persists(fake_cache, fake_broker, fake_config_service, monkeypatch):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _admin_client(app)
    resp = client.post("/settings/auth", json=LDAP_CONFIG)
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["saved"] is True and body["mode"] == MODE_LDAP
    assert body["config"]["ldap_bind_password"] == "********"
    # Applied without a restart: LDAP logins now work on the same app...
    assert TestClient(app).post("/auth/login", json={"username": "ana", "password": "ana-pw"}).status_code == 200
    # ...the admin's existing session survives (same signing key)...
    assert client.get("/settings/auth").json()["mode"] == MODE_LDAP
    # ...and the settings are persisted under the reserved key, never via /config.
    import asyncio
    stored = asyncio.run(fake_config_service.get(AUTH_SETTINGS_KEY))
    assert stored["settings"]["auth_mode"] == MODE_LDAP
    assert AUTH_SETTINGS_KEY not in client.get("/config").json()


def test_settings_save_oidc_uses_discovery_and_stores_resolved_endpoints(
    fake_cache, fake_broker, fake_config_service, monkeypatch
):
    import core.auth as core_auth

    async def fake_discover(issuer, timeout=10.0):
        assert issuer == "https://login.example.test/tenant/v2.0"
        return {"authorize_url": "https://login.example.test/authorize", "token_url": "https://login.example.test/token",
                "issuer": issuer, "scopes_supported": [], "claims_supported": []}

    monkeypatch.setattr(core_auth, "discover_oidc", fake_discover)
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    client = _admin_client(app)
    resp = client.post("/settings/auth", json={
        "auth_mode": "oidc", "oidc_provider": "entra", "oidc_issuer": "https://login.example.test/tenant/v2.0",
        "oidc_client_id": "app-id", "oidc_client_secret": "app-secret", "oidc_group_admins": "11111111",
        "oidc_authorize_url": "", "oidc_token_url": "",
    })
    assert resp.status_code == 200, resp.text
    assert "discovery ok" in resp.json()["detail"]
    mgr = app.state.auth_manager
    assert mgr.authorize_url == "https://login.example.test/authorize"
    assert mgr.token_url == "https://login.example.test/token"
    assert mgr.provider == "entra"
    assert client.get("/auth/config").json()["sso_login"] is True


def test_an_unknown_auth_mode_is_rejected_by_the_settings_api(fake_cache, fake_broker, fake_config_service):
    app = _app(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)
    assert _admin_client(app).post("/settings/auth/test", json={"auth_mode": "entra"}).status_code == 400
