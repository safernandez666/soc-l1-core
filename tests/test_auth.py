"""Tests for ``core/auth.py``: the signed session, basic-auth credentials, and
the group-claim -> profile resolution.

Ports the behavioral contract of the source fork's ``tests/test_auth_entra.py``
and the role-resolution half of ``tests/test_auth_roles.py``, adapted to the
renamed, vendor-agnostic module. What is NOT ported, deliberately:

- The fork's real group Object IDs and its "which app registration do we use"
  tests (``entra_auth_client_id`` falling back to ``entra_client_id``): that
  fallback existed only because that deployment had two Microsoft app
  registrations, one of which could not work for login. It is client-specific
  history, not a mechanism -- here there is one set of ``oidc_*`` settings.
- Its ``?token=`` magic-link exemption: this repo does not port
  ``shared/action_token.py`` (see ``api/main.py``'s module docstring).

The gate those profiles feed into is covered in ``tests/test_auth_gating.py``.
"""

from __future__ import annotations

import base64
import json
import time

import pytest
from fastapi import HTTPException

from core.auth import (
    ROLE_AUDITOR,
    DENY_NO_GROUP,
    DENY_NO_MAPPING,
    DENY_OVERAGE,
    MODE_BASIC,
    MODE_OIDC,
    ROLE_ADMIN,
    ROLE_READONLY,
    SESSION_COOKIE,
    AuthManager,
    sign_session,
    verify_session,
)

KEY = "unit-test-signing-key"

# Group identifiers are opaque strings to us -- GUIDs here only because that is
# what the most common providers issue. Nothing in core/auth.py requires it.
GID_ADMINS = "4d3ba59d-cd92-4988-a4d5-e81ab88018e1"
GID_READONLY = "61582026-bd14-45e0-90d8-01fae0f9c04b"


class _Req:
    """The two attributes ``AuthManager`` reads off a Request."""

    def __init__(self, cookies: dict, headers: dict | None = None) -> None:
        self.cookies = cookies
        self.headers = headers or {}


def _oidc_mgr(**extra) -> AuthManager:
    cfg = {
        "auth_mode": MODE_OIDC,
        "oidc_tenant_id": "t",
        "oidc_client_id": "c",
        "oidc_client_secret": "s",
        "oidc_authorize_url": "https://idp.example.test/{tenant}/authorize",
        "oidc_token_url": "https://idp.example.test/{tenant}/token",
        "oidc_group_admins": GID_ADMINS,
        "oidc_group_readonly": GID_READONLY,
        "session_secret": KEY,
        "api_public_url": "https://soc.example.test",
    }
    cfg.update(extra)
    return AuthManager(cfg)


def _basic_mgr(**extra) -> AuthManager:
    cfg = {
        "auth_mode": MODE_BASIC,
        "ui_auth_username": "operator",
        "ui_auth_password": "pw",
    }
    cfg.update(extra)
    return AuthManager(cfg)


# ---------------------------------------------------------------------------
# Signed session token
# ---------------------------------------------------------------------------


def test_sign_verify_roundtrip():
    tok = sign_session({"upn": "a@b.com", "exp": time.time() + 60}, KEY)
    data = verify_session(tok, KEY)
    assert data and data["upn"] == "a@b.com"


def test_verify_rejects_tampered_signature_and_wrong_key():
    tok = sign_session({"upn": "a@b.com", "exp": time.time() + 60}, KEY)
    body, _, sig = tok.partition(".")
    assert verify_session(f"{body}.{'0' * len(sig)}", KEY) is None
    assert verify_session(tok, "another-key") is None


def test_verify_rejects_expired():
    tok = sign_session({"upn": "a@b.com", "exp": time.time() - 1}, KEY)
    assert verify_session(tok, KEY) is None


def test_verify_handles_garbage():
    assert verify_session(None, KEY) is None
    assert verify_session("nodot", KEY) is None
    assert verify_session("a.b", KEY) is None  # bad signature
    assert verify_session("x.y", "") is None  # empty key


def test_a_payload_with_no_exp_never_verifies():
    """An unsigned-expiry session would be a permanent credential."""
    assert verify_session(sign_session({"upn": "a@b.com"}, KEY), KEY) is None


# ---------------------------------------------------------------------------
# is_enabled -- fail closed
# ---------------------------------------------------------------------------


def test_basic_mode_needs_both_username_and_password():
    assert _basic_mgr().is_enabled is True
    assert AuthManager({"auth_mode": MODE_BASIC, "ui_auth_username": "operator"}).is_enabled is False
    assert AuthManager({"auth_mode": MODE_BASIC}).is_enabled is False


def test_oidc_mode_needs_endpoints_client_and_signing_key():
    assert _oidc_mgr().is_enabled is True
    assert AuthManager({"auth_mode": MODE_OIDC}).is_enabled is False
    # No authorize endpoint -> there is no flow to start.
    assert _oidc_mgr(oidc_authorize_url="").is_enabled is False
    # No token endpoint -> the callback could never exchange the code.
    assert _oidc_mgr(oidc_token_url="").is_enabled is False
    # No signing key -> any session cookie would be forgeable.
    assert _oidc_mgr(session_secret="", oidc_client_secret="").is_enabled is False


def test_an_unknown_mode_is_never_enabled():
    """A typo in AUTH_MODE must not open the console."""
    assert AuthManager({"auth_mode": "entra", "ui_auth_username": "u",
                        "ui_auth_password": "p"}).is_enabled is False


async def test_an_unconfigured_manager_denies_with_503_naming_what_is_missing():
    mgr = AuthManager({})
    with pytest.raises(HTTPException) as exc:
        await mgr.authenticate(_Req({}))
    assert exc.value.status_code == 503
    assert "UI_AUTH_USERNAME" in exc.value.detail
    assert "OIDC_AUTHORIZE_URL" in exc.value.detail


# ---------------------------------------------------------------------------
# Basic mode
# ---------------------------------------------------------------------------


def _basic_header(user: str, password: str) -> dict:
    raw = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {raw}"}


async def test_basic_accepts_the_configured_credentials_as_admin():
    user = await _basic_mgr().authenticate(_Req({}, _basic_header("operator", "pw")))
    assert user == {"username": "operator", "name": "", "role": ROLE_ADMIN}


async def test_basic_rejects_a_wrong_password_and_a_wrong_user():
    mgr = _basic_mgr()
    for headers in (_basic_header("operator", "nope"), _basic_header("someone", "pw")):
        with pytest.raises(HTTPException) as exc:
            await mgr.authenticate(_Req({}, headers))
        assert exc.value.status_code == 401
        assert exc.value.headers["WWW-Authenticate"] == "Basic"


async def test_basic_with_no_credentials_challenges_a_machine_client():
    with pytest.raises(HTTPException) as exc:
        await _basic_mgr().authenticate(_Req({}))
    assert exc.value.status_code == 401
    assert exc.value.headers["WWW-Authenticate"] == "Basic"


async def test_basic_never_challenges_a_browser():
    """A 401 + Basic challenge on a fetch() opens the browser's native
    credentials dialog on top of the product's login page. Browsers announce
    themselves with Sec-Fetch-Mode on every request; they get a bare 401."""
    mgr = _basic_mgr()
    browser = {"sec-fetch-mode": "cors"}
    for headers in (browser, {**browser, **_basic_header("operator", "nope")}):
        with pytest.raises(HTTPException) as exc:
            await mgr.authenticate(_Req({}, headers))
        assert exc.value.status_code == 401
        assert "WWW-Authenticate" not in (exc.value.headers or {})


async def test_basic_accepts_its_own_session_cookie():
    """The cookie /auth/me issues is what carries the session across a browser
    navigation, which does not replay the Authorization header."""
    mgr = _basic_mgr(session_secret=KEY)
    tok = mgr.make_basic_session_token("operator")
    user = await mgr.authenticate(_Req({SESSION_COOKIE: tok}))
    assert user["username"] == "operator"
    assert user["role"] == ROLE_ADMIN


async def test_basic_ignores_a_cookie_signed_with_another_key():
    mgr = _basic_mgr(session_secret=KEY)
    forged = sign_session(
        {"upn": "intruder", "role": ROLE_ADMIN, "exp": time.time() + 600}, "other-key"
    )
    with pytest.raises(HTTPException) as exc:
        await mgr.authenticate(_Req({SESSION_COOKIE: forged}))
    assert exc.value.status_code == 401


def test_basic_mode_signs_sessions_without_an_extra_secret():
    """Falling back to the configured password keeps basic mode to two env
    vars, and it is still a deployment secret -- never a constant."""
    assert _basic_mgr().session_key == "pw"


# ---------------------------------------------------------------------------
# OIDC mode: the session carries the profile
# ---------------------------------------------------------------------------


def test_oidc_accepts_a_valid_session_and_carries_the_role():
    mgr = _oidc_mgr()
    tok = mgr.make_session_token(
        {"preferred_username": "juan@example.test", "name": "Juan"}, ROLE_ADMIN
    )
    user = mgr._auth_oidc(_Req({SESSION_COOKIE: tok}))
    assert user == {"username": "juan@example.test", "name": "Juan", "role": ROLE_ADMIN}


def test_a_session_with_no_role_falls_back_to_the_least_privileged_profile():
    """A cookie with no `role` can only come from a bug or an older issuer.
    Treated as read-only: the mistake costs permissions, never grants them."""
    mgr = _oidc_mgr()
    tok = sign_session({"upn": "juan@example.test", "exp": time.time() + 600}, KEY)
    assert mgr._auth_oidc(_Req({SESSION_COOKIE: tok}))["role"] == ROLE_AUDITOR


def test_oidc_rejects_a_missing_or_invalid_session():
    mgr = _oidc_mgr()
    with pytest.raises(HTTPException) as exc:
        mgr._auth_oidc(_Req({}))
    assert exc.value.status_code == 401
    with pytest.raises(HTTPException):
        mgr._auth_oidc(_Req({SESSION_COOKIE: "garbage.sig"}))


def test_make_session_token_defaults_to_the_least_privileged_profile():
    """``readonly`` is now ``auditor``; a session minted without deciding the
    profile must never be more than that."""
    from core.auth import ROLE_AUDITOR

    mgr = _oidc_mgr()
    tok = mgr.make_session_token({"preferred_username": "juan@example.test"})
    assert verify_session(tok, KEY)["role"] == ROLE_AUDITOR


def test_upn_falls_back_through_the_usual_claims():
    assert AuthManager.upn_from_claims({"preferred_username": "a"}) == "a"
    assert AuthManager.upn_from_claims({"upn": "b"}) == "b"
    assert AuthManager.upn_from_claims({"email": "c"}) == "c"
    assert AuthManager.upn_from_claims({"sub": "d"}) == "d"
    assert AuthManager.upn_from_claims({}) == "unknown"


def test_decode_id_token_extracts_claims():
    claims = {"preferred_username": "a@b.com", "name": "A"}
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
    out = AuthManager._decode_id_token(f"header.{payload}.sig")
    assert out["preferred_username"] == "a@b.com"


def test_decode_id_token_rejects_a_malformed_token():
    with pytest.raises(ValueError):
        AuthManager._decode_id_token("not-a-jwt")


# ---------------------------------------------------------------------------
# Group claim -> profile (fail-closed)
# ---------------------------------------------------------------------------


def test_the_admin_group_earns_the_admin_profile():
    assert _oidc_mgr().resolve_role({"groups": [GID_ADMINS]}) == (ROLE_ADMIN, None)


def test_the_legacy_readonly_group_earns_the_auditor_profile():
    """``oidc_group_readonly`` (pre-profiles configs) keeps working as the
    auditor mapping."""
    from core.auth import ROLE_AUDITOR

    assert _oidc_mgr().resolve_role({"groups": [GID_READONLY]}) == (ROLE_AUDITOR, None)


def test_belonging_to_both_earns_the_higher_profile():
    role, _ = _oidc_mgr().resolve_role({"groups": [GID_READONLY, GID_ADMINS]})
    assert role == ROLE_ADMIN


def test_group_ids_are_compared_case_insensitively():
    """A portal shows them lowercase; a copy/paste from another tool may not.
    Compared as-is, the person logs in with no profile and nothing says why."""
    mgr = _oidc_mgr(oidc_group_admins=GID_ADMINS.upper())
    assert mgr.resolve_role({"groups": [GID_ADMINS]}) == (ROLE_ADMIN, None)


def test_several_groups_can_be_configured_in_one_variable():
    other = "11111111-1111-1111-1111-111111111111"
    mgr = _oidc_mgr(oidc_group_admins=f"{GID_ADMINS}, {other}")
    assert mgr.resolve_role({"groups": [other]}) == (ROLE_ADMIN, None)
    # Semicolons and spaces separate too -- the env var is hand-edited.
    mgr = _oidc_mgr(oidc_group_admins=f"{GID_ADMINS};{other}")
    assert mgr.resolve_role({"groups": [other]}) == (ROLE_ADMIN, None)


def test_no_matching_group_is_denied():
    """Authenticating is not being authorized. Covers the provider-side case
    where app assignment is not required -- there, ANY account in the
    directory can authenticate against this console."""
    role, reason = _oidc_mgr().resolve_role({"groups": ["99999999-0000-0000-0000-000000000000"]})
    assert role is None
    assert reason == DENY_NO_GROUP


def test_no_group_claim_at_all_is_denied():
    role, reason = _oidc_mgr().resolve_role({"preferred_username": "juan@example.test"})
    assert role is None
    assert reason == DENY_NO_GROUP


def test_no_group_mapping_configured_grants_nothing():
    """Fail-closed: with no mapping there is nothing to tell an administrator
    apart from someone who happened to pass by."""
    mgr = _oidc_mgr(oidc_group_admins="", oidc_group_readonly="")
    assert mgr.group_mapping_configured is False
    role, reason = mgr.resolve_role({"groups": [GID_ADMINS]})
    assert role is None
    assert reason == DENY_NO_MAPPING


def test_a_claim_overage_is_distinguished_from_having_no_groups():
    """With too many groups a provider sends a claim REFERENCE, not the list.
    Without this case the diagnosis reads "is in no group", which sends you to
    add the person to a group they are already in."""
    role, reason = _oidc_mgr().resolve_role(
        {"_claim_names": {"groups": "src1"},
         "_claim_sources": {"src1": {"endpoint": "https://idp.example.test/groups"}}}
    )
    assert role is None
    assert reason == DENY_OVERAGE


def test_the_group_claim_name_is_configurable():
    """Not every provider calls it `groups` (some issue `roles`)."""
    mgr = _oidc_mgr(oidc_groups_claim="roles")
    assert mgr.resolve_role({"roles": [GID_ADMINS]}) == (ROLE_ADMIN, None)
    # And the default claim is then NOT consulted -- otherwise the mapping
    # would silently accept a claim the deployment did not configure.
    assert mgr.resolve_role({"groups": [GID_ADMINS]})[0] is None


# ---------------------------------------------------------------------------
# The OIDC generalization: endpoints are CONFIGURATION, not Microsoft's
# ---------------------------------------------------------------------------


def test_the_authorize_url_is_the_configured_one_not_a_hardcoded_provider():
    """The whole point of generalizing the fork's `entra` mode.

    The fork built this URL as an f-string around
    `login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize`, so no other
    identity provider could ever be used. Here a configured endpoint must come
    out verbatim, and Microsoft's domain must appear NOWHERE unless the
    deployment put it there.
    """
    url = _oidc_mgr().build_authorize_url("xyz")
    assert url.startswith("https://idp.example.test/t/authorize?")
    assert "microsoftonline" not in url
    assert "login.microsoftonline.com" not in url
    assert "oauth2/v2.0" not in url
    # ...and the flow is still a complete Authorization Code request.
    assert "client_id=c" in url
    assert "response_type=code" in url
    assert "state=xyz" in url
    assert "redirect_uri=https%3A%2F%2Fsoc.example.test%2Fauth%2Fcallback" in url
    assert "scope=openid+profile+email" in url


def test_the_token_url_is_the_configured_one_too():
    assert _oidc_mgr().token_url == "https://idp.example.test/t/token"
    assert "microsoftonline" not in _oidc_mgr().token_url


def test_nothing_in_the_module_hardcodes_an_identity_provider():
    """A grep, as a test: the generalization is only real while no provider
    hostname is baked into the code."""
    from pathlib import Path

    source = (Path(__file__).resolve().parent.parent / "core" / "auth.py").read_text()
    code = "\n".join(
        line for line in source.splitlines() if not line.strip().startswith("#")
    )
    # The module docstring shows an Entra ID CONFIGURATION example, which is
    # the point -- so only look after it.
    _, _, body = code.partition('"""\n\nfrom __future__')
    assert body, "module docstring layout changed; this test needs updating"
    for vendor in ("microsoftonline", "okta.com", "auth0.com", "accounts.google.com"):
        assert vendor not in body


def test_entra_id_is_reachable_as_pure_configuration():
    """The fork's hardcoded behavior, reproduced with four config values --
    which is what makes dropping the special case a generalization rather than
    a removal of a feature."""
    mgr = AuthManager({
        "auth_mode": MODE_OIDC,
        "oidc_tenant_id": "contoso-tenant-id",
        "oidc_client_id": "app-id",
        "oidc_client_secret": "app-secret",
        "oidc_authorize_url":
            "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize",
        "oidc_token_url": "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token",
        "api_public_url": "https://soc.example.test",
    })
    assert mgr.is_enabled is True
    assert mgr.build_authorize_url("s").startswith(
        "https://login.microsoftonline.com/contoso-tenant-id/oauth2/v2.0/authorize?"
    )
    assert mgr.token_url == (
        "https://login.microsoftonline.com/contoso-tenant-id/oauth2/v2.0/token"
    )


def test_a_provider_without_a_tenant_placeholder_is_left_alone():
    mgr = _oidc_mgr(
        oidc_authorize_url="https://idp.example.test/oauth/authorize",
        oidc_token_url="https://idp.example.test/oauth/token",
    )
    assert mgr.build_authorize_url("s").startswith("https://idp.example.test/oauth/authorize?")


def test_the_redirect_uri_is_derived_from_the_public_url_or_overridden():
    assert _oidc_mgr().redirect_uri == "https://soc.example.test/auth/callback"
    assert _oidc_mgr(
        oidc_redirect_uri="https://other.example.test/auth/callback"
    ).redirect_uri == "https://other.example.test/auth/callback"


def test_cookies_are_marked_secure_only_behind_https():
    assert _oidc_mgr().cookie_secure is True
    assert _oidc_mgr(api_public_url="http://soc.lan:8100").cookie_secure is False
