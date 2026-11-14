"""Tests for the gate in ``api/main.py``: who gets through unauthenticated,
who does not, and the ``/auth/*`` routes themselves.

``core/auth.py``'s own unit tests live in ``tests/test_auth.py``; this file is
about the wiring -- that the middleware actually blocks a real route, that the
allowlist is exactly the login flow plus the login page, and that the
``/auth/me`` payload is the shape ``api/static/sidebar.js`` parses.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from api.main import auth_config_from_env, create_app
from core.auth import (
    MODE_OIDC,
    OAUTH_STATE_COOKIE,
    ROLE_ADMIN,
    ROLE_READONLY,
    SESSION_COOKIE,
)
from plugins.registry import load_registry

OIDC_KEY = "gating-test-signing-key"
GID_ADMINS = "aaaaaaaa-0000-0000-0000-000000000001"
GID_READONLY = "bbbbbbbb-0000-0000-0000-000000000002"

OIDC_CONFIG = {
    "auth_mode": MODE_OIDC,
    "oidc_tenant_id": "t",
    "oidc_client_id": "c",
    "oidc_client_secret": "s",
    "oidc_authorize_url": "https://idp.example.test/{tenant}/authorize",
    "oidc_token_url": "https://idp.example.test/{tenant}/token",
    "oidc_group_admins": GID_ADMINS,
    "oidc_group_readonly": GID_READONLY,
    "session_secret": OIDC_KEY,
    "api_public_url": "http://soc.example.test",
}


def _build(auth_config: dict | None, fake_cache, fake_broker, fake_config_service):
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    return create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        auth_config=auth_config,
    )


@pytest.fixture
def oidc_app(fake_cache, fake_broker, fake_config_service):
    return _build(OIDC_CONFIG, fake_cache, fake_broker, fake_config_service)


@pytest.fixture
def unconfigured_app(fake_cache, fake_broker, fake_config_service):
    """An app with NO auth configured -- what a deployment that forgot the env
    vars looks like."""
    return _build(None, fake_cache, fake_broker, fake_config_service)


def _session_client(app, role: str) -> TestClient:
    """A client holding an OIDC session cookie for *role*."""
    token = app.state.auth_manager.make_session_token(
        {"preferred_username": "juan@example.test", "name": "Juan"}, role
    )
    client = TestClient(app)
    client.cookies.set(SESSION_COOKIE, token)
    return client


# ---------------------------------------------------------------------------
# The gate blocks real routes
# ---------------------------------------------------------------------------

GATED_ROUTES = (
    "/plugins",
    "/mitre/coverage",
    "/dashboard/kpis",
    "/incidents",
    "/guardrails",
    "/config",
    "/",
)


@pytest.mark.parametrize("path", GATED_ROUTES)
def test_an_unauthenticated_request_to_a_real_route_is_blocked(
    unauthenticated_test_client: TestClient, path: str
) -> None:
    resp = unauthenticated_test_client.get(path, follow_redirects=False)
    assert resp.status_code == 401, path
    # Basic mode: the header is what makes a browser prompt instead of
    # showing a bare error page.
    assert resp.headers["WWW-Authenticate"] == "Basic"


def test_the_same_routes_answer_once_authenticated(api_test_client: TestClient) -> None:
    """The gate is what blocks them, not a broken app."""
    for path in ("/plugins", "/mitre/coverage", "/dashboard/kpis", "/incidents", "/guardrails"):
        assert api_test_client.get(path).status_code == 200, path


def test_wrong_credentials_do_not_get_through(api_app) -> None:
    client = TestClient(api_app, headers={"Authorization": "Basic bm9wZTpub3Bl"})
    assert client.get("/plugins").status_code == 401


def test_a_gated_static_page_needs_a_session(
    unauthenticated_test_client: TestClient, api_test_client: TestClient
) -> None:
    """Defense in depth: the HTML shells are gated too, not just the JSON they
    fetch -- otherwise the console loads and then fails route by route."""
    for page in ("dashboard.html", "incidents.html", "guardrails.html",
                 "marketplace.html", "mitre.html", "config.html"):
        assert unauthenticated_test_client.get(f"/static/{page}").status_code == 401, page
        assert api_test_client.get(f"/static/{page}").status_code == 200, page


def test_a_browser_navigation_redirects_to_login_without_the_native_prompt(
    unauthenticated_test_client: TestClient,
) -> None:
    resp = unauthenticated_test_client.get(
        "/static/dashboard.html",
        headers={"Accept": "text/html"},
        follow_redirects=False,
    )
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html"
    assert "WWW-Authenticate" not in resp.headers


@pytest.mark.parametrize("path", ("/dashboard/kpis", "/auth/me"))
def test_a_browser_fetch_gets_a_bare_401_without_the_native_prompt(
    unauthenticated_test_client: TestClient, path: str
) -> None:
    """Regression: after 'Cerrar sesión', a tab still polling the API (or
    sidebar.js asking /auth/me) got 401 + WWW-Authenticate: Basic and Chrome
    opened its native credentials dialog over the login page. A browser
    fetch() is identified by Sec-Fetch-Mode and gets the 401 with no
    challenge; the page decides what to do with it."""
    resp = unauthenticated_test_client.get(
        path, headers={"Sec-Fetch-Mode": "cors", "Accept": "application/json"}, follow_redirects=False
    )
    assert resp.status_code == 401, path
    assert "WWW-Authenticate" not in resp.headers, path


# ---------------------------------------------------------------------------
# ...and lets exactly the login flow through
# ---------------------------------------------------------------------------


def test_the_login_page_is_public(unauthenticated_test_client: TestClient) -> None:
    resp = unauthenticated_test_client.get("/static/login.html")
    assert resp.status_code == 200
    # It has to be able to ask what mode to draw.
    assert "/auth/config" in resp.text


def test_the_login_pages_assets_are_public(unauthenticated_test_client: TestClient) -> None:
    """A gated stylesheet would render the login page unusable."""
    for asset in ("/static/tailwind.css", "/static/sidebar.css", "/static/sidebar.js",
                  "/static/assets/soar-shield.svg"):
        assert unauthenticated_test_client.get(asset).status_code == 200, asset


def test_the_auth_routes_are_public(unauthenticated_test_client: TestClient) -> None:
    resp = unauthenticated_test_client.get("/auth/config")
    assert resp.status_code == 200
    body = resp.json()
    assert (body["mode"], body["enabled"], body["login_url"]) == ("basic", True, "/auth/login")
    # What the login page draws: a password form here, no SSO button.
    assert body["password_login"] is True and body["sso_login"] is False
    assert [r["id"] for r in body["roles"]] == ["admin", "analyst", "auditor"]
    # /auth/login reachable with no session (it is what creates one).
    resp = unauthenticated_test_client.get("/auth/login", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html"


def test_health_stays_public_for_container_probes(
    unauthenticated_test_client: TestClient,
) -> None:
    assert unauthenticated_test_client.get("/health").status_code == 200


def test_auth_me_still_requires_credentials(
    unauthenticated_test_client: TestClient,
) -> None:
    """Public route, not an open one: it is the credential check itself."""
    assert unauthenticated_test_client.get("/auth/me").status_code == 401


# ---------------------------------------------------------------------------
# /auth/me: the shape api/static/sidebar.js parses, and the cookie it issues
# ---------------------------------------------------------------------------


def test_auth_me_returns_the_shape_sidebar_js_reads(api_test_client: TestClient) -> None:
    """``marcarPerfil()`` does ``d.user`` then ``u.role``/``u.name``/
    ``u.username``. Keep this payload and that function keeps working."""
    body = api_test_client.get("/auth/me").json()
    assert body["authenticated"] is True
    user = body["user"]
    assert set(user) == {"username", "name", "role"}
    assert user["username"] == "test-operator"
    assert user["role"] == ROLE_ADMIN


def test_sidebar_js_reads_exactly_those_fields() -> None:
    """Pins the contract from the consumer's side, so a rename of either one
    fails here instead of silently showing an empty user box."""
    source = (
        Path(__file__).resolve().parent.parent / "api" / "static" / "sidebar.js"
    ).read_text()
    assert "fetch(\"/auth/me\"" in source
    assert "d && d.user" in source
    assert "u && u.role" in source


def test_auth_me_issues_a_session_cookie_in_basic_mode(api_test_client: TestClient) -> None:
    """The login page authenticates with a header, but the browser does not
    replay it on the navigation to a gated page -- this cookie is what does."""
    resp = api_test_client.get("/auth/me")
    assert SESSION_COOKIE in resp.cookies
    raw = resp.headers["set-cookie"]
    assert "HttpOnly" in raw
    assert "SameSite=lax" in raw
    # Not Secure: this test app has no HTTPS public URL configured. A Secure
    # cookie over plain HTTP would be dropped by the browser and the session
    # would appear to vanish right after login.
    assert "Secure" not in raw


def test_the_cookie_alone_then_authenticates_a_gated_page(api_app) -> None:
    client = TestClient(api_app)  # no Authorization header
    token = api_app.state.auth_manager.make_basic_session_token("test-operator")
    client.cookies.set(SESSION_COOKIE, token)
    assert client.get("/static/dashboard.html").status_code == 200


def test_logout_clears_the_session_cookie(api_test_client: TestClient) -> None:
    api_test_client.get("/auth/me")
    resp = api_test_client.get("/auth/logout", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html"
    assert 'soc_session=""' in resp.headers["set-cookie"] or "Max-Age=0" in resp.headers["set-cookie"]


# ---------------------------------------------------------------------------
# Nothing configured: 503 everywhere, never open access
# ---------------------------------------------------------------------------


def test_an_unconfigured_deployment_serves_nothing_but_says_why(unconfigured_app) -> None:
    client = TestClient(unconfigured_app)
    for path in ("/plugins", "/dashboard/kpis", "/static/dashboard.html", "/auth/me"):
        resp = client.get(path, follow_redirects=False)
        assert resp.status_code == 503, path
        detail = resp.json()["detail"]
        assert "UI_AUTH_USERNAME" in detail, path


def test_an_unconfigured_deployment_still_serves_the_login_page(unconfigured_app) -> None:
    """So the operator sees the explanation instead of a blank 503 page."""
    client = TestClient(unconfigured_app)
    assert client.get("/static/login.html").status_code == 200
    body = client.get("/auth/config").json()
    assert (body["mode"], body["enabled"], body["login_url"]) == ("basic", False, "/auth/login")


# ---------------------------------------------------------------------------
# OIDC mode end to end (no live provider)
# ---------------------------------------------------------------------------


def test_oidc_login_redirects_to_the_configured_provider(oidc_app) -> None:
    client = TestClient(oidc_app)
    resp = client.get("/auth/login", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"].startswith("https://idp.example.test/t/authorize?")
    assert "microsoftonline" not in resp.headers["location"]
    # The state cookie is what the callback compares against.
    assert OAUTH_STATE_COOKIE in resp.cookies


def test_oidc_sends_a_browser_to_the_login_page_instead_of_a_bare_401(oidc_app) -> None:
    client = TestClient(oidc_app)
    resp = client.get(
        "/static/dashboard.html", headers={"accept": "text/html"}, follow_redirects=False
    )
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html"
    # An API call (no text/html) gets the status, not a redirect to a page it
    # cannot use.
    assert client.get("/plugins").status_code == 401


def test_oidc_callback_without_a_matching_state_goes_back_with_an_error(oidc_app) -> None:
    client = TestClient(oidc_app)
    resp = client.get("/auth/callback?code=x&state=forged", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html?error=state"


def test_oidc_callback_issues_a_session_for_a_mapped_group(oidc_app, monkeypatch) -> None:
    async def fake_exchange(code: str, nonce: str | None = None) -> dict:
        assert code == "the-code"
        return {"preferred_username": "juan@example.test", "name": "Juan",
                "groups": [GID_ADMINS]}

    monkeypatch.setattr(oidc_app.state.auth_manager, "exchange_code", fake_exchange)
    client = TestClient(oidc_app)
    client.cookies.set(OAUTH_STATE_COOKIE, "st")
    resp = client.get("/auth/callback?code=the-code&state=st", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/dashboard.html"
    assert SESSION_COOKIE in resp.cookies
    # ...and that session really opens the console.
    assert client.get("/plugins").status_code == 200
    assert client.get("/auth/me").json()["user"]["role"] == ROLE_ADMIN


def test_oidc_callback_denies_an_unmapped_group_instead_of_granting(
    oidc_app, monkeypatch
) -> None:
    """Fail-closed at the route, not just in resolve_role: a valid login with
    no mapped group must leave with NO session."""
    async def fake_exchange(code: str, nonce: str | None = None) -> dict:
        return {"preferred_username": "nadie@example.test", "groups": ["ffffffff-dead"]}

    monkeypatch.setattr(oidc_app.state.auth_manager, "exchange_code", fake_exchange)
    client = TestClient(oidc_app)
    client.cookies.set(OAUTH_STATE_COOKIE, "st")
    resp = client.get("/auth/callback?code=c&state=st", follow_redirects=False)
    assert resp.status_code == 302
    assert resp.headers["location"] == "/static/login.html?error=nogroup"
    assert SESSION_COOKIE not in resp.cookies
    assert client.get("/plugins").status_code == 401


def test_a_failed_code_exchange_does_not_leak_the_provider_error(
    oidc_app, monkeypatch
) -> None:
    async def boom(code: str) -> dict:
        raise RuntimeError("invalid_client: secret expired")

    monkeypatch.setattr(oidc_app.state.auth_manager, "exchange_code", boom)
    client = TestClient(oidc_app)
    client.cookies.set(OAUTH_STATE_COOKIE, "st")
    resp = client.get("/auth/callback?code=c&state=st", follow_redirects=False)
    assert resp.headers["location"] == "/static/login.html?error=auth"


# ---------------------------------------------------------------------------
# The read-only profile mutates nothing
# ---------------------------------------------------------------------------


def test_a_readonly_session_cannot_mutate_anything(oidc_app) -> None:
    client = _session_client(oidc_app, ROLE_READONLY)
    for method, path in (
        ("post", "/config/widget-prefs"),
        ("post", "/incidents/INC-1/approve"),
        ("post", "/plugins/wazuh/enable"),
        ("delete", "/guardrails/1"),
    ):
        resp = getattr(client, method)(path)
        assert resp.status_code == 403, path
        assert "Auditor" in resp.json()["detail"]  # legacy readonly == auditor


def test_the_write_gate_is_by_method_so_a_new_route_is_born_protected(oidc_app) -> None:
    """403 before 404, on a route that does not exist: the guarantee that
    gating by method gives over a per-endpoint dependency somebody forgets."""
    client = _session_client(oidc_app, ROLE_READONLY)
    assert client.post("/a-route-that-does-not-exist-yet").status_code == 403


def test_a_readonly_session_can_still_read_the_whole_console(oidc_app) -> None:
    client = _session_client(oidc_app, ROLE_READONLY)
    for path in ("/plugins", "/dashboard/kpis", "/static/dashboard.html", "/auth/me"):
        assert client.get(path).status_code == 200, path


def test_an_admin_session_passes_the_write_gate(oidc_app) -> None:
    client = _session_client(oidc_app, ROLE_ADMIN)
    resp = client.post("/config/widget-prefs", json={"name": "Acme SOC"})
    assert resp.status_code == 200


# ---------------------------------------------------------------------------
# The environment contract (what a deployment has to set)
# ---------------------------------------------------------------------------


def test_auth_config_from_env_reads_the_documented_variables(monkeypatch) -> None:
    monkeypatch.setenv("AUTH_MODE", "oidc")
    monkeypatch.setenv("UI_AUTH_USERNAME", "u")
    monkeypatch.setenv("UI_AUTH_PASSWORD", "p")
    monkeypatch.setenv("OIDC_AUTHORIZE_URL", "https://idp.example.test/authorize")
    monkeypatch.setenv("OIDC_TOKEN_URL", "https://idp.example.test/token")
    monkeypatch.setenv("OIDC_CLIENT_ID", "cid")
    monkeypatch.setenv("OIDC_GROUP_ADMINS", GID_ADMINS)
    monkeypatch.setenv("SESSION_SECRET", "k")
    cfg = auth_config_from_env()
    assert cfg["auth_mode"] == "oidc"
    assert cfg["ui_auth_username"] == "u"
    assert cfg["oidc_authorize_url"] == "https://idp.example.test/authorize"
    assert cfg["oidc_group_admins"] == GID_ADMINS
    assert cfg["session_secret"] == "k"


def test_auth_config_from_env_defaults_to_basic_and_to_nothing_configured(
    monkeypatch,
) -> None:
    """An env with nothing set must NOT produce an enabled manager."""
    for var in ("AUTH_MODE", "UI_AUTH_USERNAME", "UI_AUTH_PASSWORD", "SESSION_SECRET"):
        monkeypatch.delenv(var, raising=False)
    cfg = auth_config_from_env()
    assert cfg["auth_mode"] == "basic"

    from core.auth import AuthManager

    assert AuthManager(cfg).is_enabled is False
