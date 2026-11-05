"""Authentication for the API and the dashboard UI.

Two modes, both vendor-agnostic:

- ``basic``: HTTP Basic auth against an env-configured username/password
  (``UI_AUTH_USERNAME`` / ``UI_AUTH_PASSWORD``). Single operator, no identity
  provider needed -- what a lab or a single-tenant deployment uses.
- ``oidc``: generic OpenID Connect Authorization Code flow. After login the
  operator's identity (and the profile resolved from the provider's group
  claim) is stored in an HMAC-signed, HttpOnly session cookie, so an approved
  action is attributed to a real person, not to "operator".

Ported from the source fork's ``api/auth.py``, with ONE deliberate change:
the fork's second mode was ``entra`` and hardcoded Microsoft's endpoints
(``https://login.microsoftonline.com/{tenant}/oauth2/v2.0/{authorize,token}``)
in ``AuthManager.__init__``. This repo keeps zero client- and zero
vendor-specific code in ``core/`` (see ``core/models.py`` and
``plugins/base.py``), so the mode is the generic ``oidc`` one and both
endpoints are CONFIGURATION (``oidc_authorize_url`` / ``oidc_token_url``).
Microsoft Entra ID is then one configuration of it, not a code path::

    AUTH_MODE=oidc
    OIDC_TENANT_ID=<tenant guid>
    OIDC_AUTHORIZE_URL=https://login.microsoftonline.com/{tenant}/oauth2/v2.0/authorize
    OIDC_TOKEN_URL=https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token

...and Keycloak, Okta, Auth0 or Authentik are the same four lines pointed
somewhere else. ``{tenant}`` in either URL is substituted with
``oidc_tenant_id`` purely as a convenience for providers whose URLs embed a
tenant/realm; a provider without one just configures the full URL.

This module is cross-cutting infrastructure (``api/main.py``'s gating
middleware depends on it), NOT a plugin: ``plugins/base.py`` defines
connector/enricher/action plugin types, and authentication is none of those.

The session cookie is signed with the standard library only (hmac/hashlib),
so no extra dependency is required.

Fail-closed is the rule throughout, in three places:

1. ``is_enabled`` false (the active mode is not configured) -> every request
   is denied with 503 naming what is missing. Never silent open access.
2. A configured-but-unmatched group -> denied. Authenticating is not being
   authorized: most identity providers let any account in the directory
   complete a login against an app that does not require assignment, so
   membership in a mapped group is what actually grants access here.
3. No group mapping configured at all -> denied (``DENY_NO_MAPPING``), because
   with no mapping there is no way to tell an administrator from someone who
   happened to pass by.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from urllib.parse import urlencode

import httpx
import structlog
from fastapi import HTTPException, Request, status
from fastapi.security import HTTPBasic

logger = structlog.get_logger()
security = HTTPBasic(auto_error=False)

SESSION_COOKIE = "soc_session"
OAUTH_STATE_COOKIE = "soc_oauth_state"

MODE_BASIC = "basic"
MODE_OIDC = "oidc"

# Dashboard profiles. `admin` can execute (approve, close, configure);
# `readonly` sees everything and mutates nothing. In oidc mode they are
# resolved from the provider's group claim against the group IDs configured
# for this deployment.
ROLE_ADMIN = "admin"
ROLE_READONLY = "readonly"

# Why a valid login can still end up with no profile. These travel to the
# frontend as `?error=` so the login page can say what happened instead of
# just "auth".
DENY_NO_GROUP = "nogroup"        # authenticated fine, in none of the SOC groups
DENY_NO_MAPPING = "nomapping"    # no groups configured on our side
DENY_OVERAGE = "groups_overage"  # the provider sent a claim reference, not the list

DEFAULT_SCOPES = "openid profile email"
DEFAULT_GROUPS_CLAIM = "groups"


# ----------------------------------------------------------------------------
# Signed session token (stdlib HMAC; no external dependency)
# ----------------------------------------------------------------------------

def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def sign_session(payload: dict, key: str) -> str:
    """Return ``<payload_b64>.<hmac_sha256_hex>`` for *payload* signed with *key*."""
    body = _b64e(json.dumps(payload, separators=(",", ":"), sort_keys=True).encode())
    sig = hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def verify_session(token: str | None, key: str) -> dict | None:
    """Validate a signed session token. Returns the payload dict or ``None``.

    Returns None on a missing/malformed token, a bad signature, or an expired
    ``exp`` claim (unix seconds).
    """
    if not token or "." not in token or not key:
        return None
    body, _, sig = token.partition(".")
    expected = hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, sig):
        return None
    try:
        data = json.loads(_b64d(body))
    except Exception:  # noqa: BLE001 - any decode failure is just an invalid token
        return None
    exp = data.get("exp", 0)
    if not isinstance(exp, (int, float)) or time.time() > exp:
        return None
    return data


def _normalize_groups(value) -> set[str]:
    """Normalize a group list (comma/space/semicolon separated, or a real list)
    to a lowercased set.

    Lowercasing is not cosmetic: group identifiers are case-insensitive in
    every provider that issues GUIDs for them, and a portal shows them
    lowercase, but a copy/paste from another tool can arrive uppercase. Compared
    as-is, the person would log in with no profile and nothing would say why.
    """
    if isinstance(value, (list, tuple, set)):
        raw = value
    else:
        raw = str(value or "").replace(";", ",").replace(" ", ",").split(",")
    return {str(g).strip().lower() for g in raw if str(g).strip()}


class AuthManager:
    """Authentication manager -- HTTP Basic auth and generic OIDC."""

    def __init__(self, config: dict):
        self.config = config or {}
        config = self.config
        self.mode = config.get("auth_mode") or MODE_BASIC  # basic | oidc
        # Basic auth
        self.basic_user = config.get("ui_auth_username", "") or ""
        self.basic_pass = config.get("ui_auth_password", "") or ""
        # OIDC provider. Both endpoints are configuration -- see the module
        # docstring on why this is NOT hardcoded to any one provider.
        self.tenant_id = config.get("oidc_tenant_id", "") or ""
        self.client_id = config.get("oidc_client_id", "") or ""
        self.client_secret = config.get("oidc_client_secret", "") or ""
        self.authorize_url = self._expand(config.get("oidc_authorize_url", ""))
        self.token_url = self._expand(config.get("oidc_token_url", ""))
        self.scopes = config.get("oidc_scopes") or DEFAULT_SCOPES
        self.groups_claim = config.get("oidc_groups_claim") or DEFAULT_GROUPS_CLAIM
        # Group identifier -> profile.
        self.groups_admin = _normalize_groups(config.get("oidc_group_admins", ""))
        self.groups_readonly = _normalize_groups(config.get("oidc_group_readonly", ""))
        self.public_url = (config.get("api_public_url", "") or "").rstrip("/")
        self.redirect_uri = config.get("oidc_redirect_uri", "") or (
            f"{self.public_url}/auth/callback" if self.public_url else ""
        )
        # Session cookie signing key + lifetime. Falling back to a secret the
        # deployment already has means basic mode needs no extra env var to
        # issue a session cookie; it is still a real secret, never a constant.
        self.session_key = (
            config.get("session_secret", "")
            or self.client_secret
            or self.basic_pass
        )
        self.session_ttl = int(config.get("session_ttl_minutes") or 480) * 60

    def _expand(self, url: str) -> str:
        """Substitute ``{tenant}`` in a configured endpoint URL.

        A convenience for providers that embed a tenant/realm in their
        endpoints (Entra ID, Keycloak): the same tenant value then appears once
        in config instead of twice in two long URLs. A provider without one
        configures the full URL and this is a no-op.
        """
        if not url:
            return ""
        return url.replace("{tenant}", self.tenant_id).replace("{realm}", self.tenant_id)

    @property
    def is_enabled(self) -> bool:
        if self.mode == MODE_BASIC:
            return bool(self.basic_user and self.basic_pass)
        if self.mode == MODE_OIDC:
            return bool(
                self.authorize_url and self.token_url and self.client_id and self.session_key
            )
        return False

    @property
    def cookie_secure(self) -> bool:
        """Mark cookies Secure once the deployment's public URL is HTTPS."""
        return self.public_url.lower().startswith("https")

    async def authenticate(self, request: Request) -> dict:
        """Authenticate a request. Returns a user dict or raises HTTPException.

        Fails closed: if the active mode is not configured, access is denied
        (503, naming the missing settings) rather than granting anonymous
        access.
        """
        if not self.is_enabled:
            logger.error("auth_not_configured", mode=self.mode)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"Authentication is not configured (auth_mode={self.mode!r}), so "
                    "every request is denied. For basic mode set UI_AUTH_USERNAME and "
                    "UI_AUTH_PASSWORD; for oidc mode set OIDC_AUTHORIZE_URL, "
                    "OIDC_TOKEN_URL, OIDC_CLIENT_ID and SESSION_SECRET."
                ),
            )
        if self.mode == MODE_OIDC:
            return self._auth_oidc(request)
        return await self._auth_basic(request)

    # ------------------------------------------------------------------
    # Basic
    # ------------------------------------------------------------------

    async def _auth_basic(self, request: Request) -> dict:
        # Accept a valid signed session cookie first. The login page
        # authenticates via a fetch() to /auth/me with an Authorization header,
        # but a browser navigation to a gated /static/*.html page does NOT
        # replay that header, so /auth/me issues this cookie to carry the
        # authenticated session across that navigation.
        data = verify_session(request.cookies.get(SESSION_COOKIE), self.session_key)
        if data:
            return {
                "username": data.get("upn") or self.basic_user,
                "name": data.get("name", ""),
                "role": data.get("role") or ROLE_ADMIN,
            }
        credentials = await security(request)
        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers={"WWW-Authenticate": "Basic"},
            )
        is_user = secrets.compare_digest(credentials.username, self.basic_user)
        is_pass = secrets.compare_digest(credentials.password, self.basic_pass)
        if not (is_user and is_pass):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        # Basic mode is the single-operator deployment: that operator IS the
        # administrator. There is no group claim to resolve a profile from.
        return {"username": credentials.username, "name": "", "role": ROLE_ADMIN}

    # ------------------------------------------------------------------
    # OIDC (Authorization Code + signed session cookie)
    # ------------------------------------------------------------------

    def _auth_oidc(self, request: Request) -> dict:
        data = verify_session(request.cookies.get(SESSION_COOKIE), self.session_key)
        if not data:
            # No valid session -- 401 makes the dashboard pages redirect to
            # login.html, which starts the OIDC flow.
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED, detail="No valid session"
            )
        # The profile was resolved at login and travels signed in the cookie. A
        # session with no `role` is treated as the LEAST privileged profile,
        # never as admin.
        return {
            "username": data.get("upn") or "unknown",
            "name": data.get("name", ""),
            "role": data.get("role") or ROLE_READONLY,
        }

    # ------------------------------------------------------------------
    # Group claim -> profile
    # ------------------------------------------------------------------

    @property
    def group_mapping_configured(self) -> bool:
        return bool(self.groups_admin or self.groups_readonly)

    def resolve_role(self, claims: dict) -> tuple[str | None, str | None]:
        """The profile these claims earn, or ``(None, reason)``.

        Returns ``(role, None)`` when it resolves and ``(None, reason)`` when
        the person authenticated fine but no profile applies to them.

        Deliberately fail-closed, and it covers a gap that does NOT depend on
        us: an identity provider that does not require explicit app assignment
        (the default in several of them) lets ANY account in the directory
        authenticate against this console. If authenticating alone granted
        access, the console would be open to the whole organization. Requiring
        membership in a mapped group closes that from here.
        """
        if not self.group_mapping_configured:
            # With no mapping there is no way to tell an administrator from
            # someone who happened to pass by. Deny rather than over-grant.
            return None, DENY_NO_MAPPING

        # Providers do not send the group list when the user belongs to too
        # many groups (Entra ID: >150 in an id_token); they send a reference to
        # go fetch it from their directory API instead (OIDC distributed
        # claims: `_claim_names`/`_claim_sources`). Without this case it looked
        # identical to "is in no group", which is a completely different
        # diagnosis -- it sends you to add the person to a group they are
        # already in.
        if not claims.get(self.groups_claim) and (
            claims.get("_claim_names") or claims.get("_claim_sources")
        ):
            return None, DENY_OVERAGE

        groups = _normalize_groups(claims.get(self.groups_claim) or [])
        if groups & self.groups_admin:
            return ROLE_ADMIN, None
        if groups & self.groups_readonly:
            return ROLE_READONLY, None
        return None, DENY_NO_GROUP

    def build_authorize_url(self, state: str) -> str:
        """Build the provider's authorize URL for the OAuth redirect."""
        query = urlencode({
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "response_mode": "query",
            "scope": self.scopes,
            "state": state,
        })
        return f"{self.authorize_url}?{query}"

    async def exchange_code(self, code: str) -> dict:
        """Exchange an authorization code for tokens; return the id_token claims."""
        async with httpx.AsyncClient(timeout=30) as client:
            resp = await client.post(self.token_url, data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "scope": self.scopes,
            })
            resp.raise_for_status()
            tokens = resp.json()
        id_token = tokens.get("id_token")
        if not id_token:
            raise ValueError("token response missing id_token")
        return self._decode_id_token(id_token)

    @staticmethod
    def _decode_id_token(id_token: str) -> dict:
        """Decode JWT claims WITHOUT signature verification.

        Same documented caveat as the source fork: this is acceptable because
        the id_token is received over TLS directly from the provider's token
        endpoint, in the confidential-client code exchange this process
        authenticated itself for -- it is not a token handed over by the
        browser. Full JWKS signature validation remains a future hardening,
        and is what would be REQUIRED before trusting an id_token from any
        other path (e.g. an implicit/hybrid flow).
        """
        parts = id_token.split(".")
        if len(parts) < 2:
            raise ValueError("malformed id_token")
        return json.loads(_b64d(parts[1]))

    def make_basic_session_token(self, username: str) -> str:
        """Build a signed session cookie value for a basic-auth login."""
        payload = {
            "upn": username,
            "name": username,
            "role": ROLE_ADMIN,
            "exp": time.time() + self.session_ttl,
        }
        return sign_session(payload, self.session_key)

    @staticmethod
    def upn_from_claims(claims: dict) -> str:
        return (
            claims.get("preferred_username")
            or claims.get("upn")
            or claims.get("email")
            or claims.get("sub")
            or "unknown"
        )

    def make_session_token(self, claims: dict, role: str = ROLE_READONLY) -> str:
        """Build a signed session cookie value from id_token claims.

        *role* comes already resolved from `resolve_role`. The default is the
        least privileged profile: if a caller gets here without deciding the
        profile, the mistake costs permissions, never grants them.
        """
        payload = {
            "upn": self.upn_from_claims(claims),
            "name": claims.get("name", ""),
            "role": role,
            "exp": time.time() + self.session_ttl,
        }
        return sign_session(payload, self.session_key)

    def get_current_user(self):
        """FastAPI dependency."""
        return self.authenticate
