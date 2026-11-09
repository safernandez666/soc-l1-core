"""Authentication and profiles for the API and the dashboard UI.

Three ways in, all vendor-agnostic, all ending in the same HMAC-signed,
HttpOnly session cookie that carries who the operator is and which
profile they hold:

- ``basic``: a local username/password (``UI_AUTH_USERNAME`` /
  ``UI_AUTH_PASSWORD``). The single-operator deployment -- and, in every
  other mode, the break-glass account: it stays valid even while SSO is
  misconfigured or the identity provider is down, so an operator can never
  be locked out of their own console by a settings change.
- ``oidc``: OpenID Connect Authorization Code flow against any provider.
  Microsoft Entra ID, Okta and ADFS are *configurations* of it (a preset
  and an issuer; the authorize/token endpoints come from the provider's
  discovery document), never code paths -- ``core/`` keeps zero vendor code.
- ``ldap``: username/password validated directly against an Active
  Directory / LDAP domain controller (bind as the user), with the profile
  taken from group membership (nested groups included). What a client
  without ADFS or Entra needs.

Profiles (``ROLES``): ``admin`` operates and configures everything;
``analyst`` sees everything and decides on incidents (approve / reject)
but cannot change the platform's configuration; ``auditor`` sees
everything and changes nothing. ``is_allowed`` is the one matrix that
decides, used by the gating middleware in ``api/main.py``. The former
``readonly`` profile is accepted as an alias of ``auditor`` so sessions
and configurations from before this change keep working.

Fail-closed is the rule throughout:

1. Nothing configured -> every request is denied with 503 naming what is
   missing. Never silent open access.
2. Authenticated but in no mapped group -> denied. Most providers let any
   directory account complete a login against an app; membership in a
   mapped group is what grants access here.
3. No group mapping at all -> denied: nothing could tell an administrator
   from someone who happened to pass by.

The session cookie is signed with the standard library only (hmac/hashlib).
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import secrets
import ssl
import time
from typing import Any, Optional
from urllib.parse import urlencode

import httpx
import jwt
import structlog
from fastapi import HTTPException, Request, status
from fastapi.security import HTTPBasic

logger = structlog.get_logger()
security = HTTPBasic(auto_error=False)


def is_browser_request(request: Request) -> bool:
    """Whether *request* comes from a web browser (a navigation or a ``fetch``).

    Every current browser sends ``Sec-Fetch-Mode`` on every request it makes;
    curl, python-requests and other machine clients do not.
    """
    return "sec-fetch-mode" in request.headers


def basic_challenge(request: Request) -> dict[str, str]:
    """The ``WWW-Authenticate: Basic`` challenge for a 401 -- or nothing when
    the client is a browser.

    A browser that receives that header on a ``fetch()`` opens its native
    credentials dialog on top of the product's own login page (and keeps
    doing so from any tab still polling after a logout). The challenge only
    helps machine clients that wait for it, so only they get it.
    """
    return {} if is_browser_request(request) else {"WWW-Authenticate": "Basic"}

SESSION_COOKIE = "soc_session"
OAUTH_STATE_COOKIE = "soc_oauth_state"
OAUTH_NONCE_COOKIE = "soc_oauth_nonce"

MODE_BASIC = "basic"
MODE_OIDC = "oidc"
MODE_LDAP = "ldap"
MODES = (MODE_BASIC, MODE_OIDC, MODE_LDAP)

ROLE_ADMIN = "admin"
ROLE_ANALYST = "analyst"
ROLE_AUDITOR = "auditor"
ROLE_READONLY = "readonly"  # legacy alias of auditor (sessions/config from before)
ROLES = (ROLE_ADMIN, ROLE_ANALYST, ROLE_AUDITOR)
ROLE_LABELS = {
    ROLE_ADMIN: "Administrador",
    ROLE_ANALYST: "Analista",
    ROLE_AUDITOR: "Auditor",
}
ROLE_HELP = {
    ROLE_ADMIN: "Opera incidentes y cambia toda la configuración.",
    ROLE_ANALYST: "Ve todo el panel y aprueba o rechaza acciones; no cambia la configuración.",
    ROLE_AUDITOR: "Ve todo el panel; no ejecuta acciones ni cambia nada.",
}

# Why a valid login can still end up with no profile (travel as ?error= so
# the login page can say what happened).
DENY_NO_GROUP = "nogroup"        # authenticated fine, in none of the SOC groups
DENY_NO_MAPPING = "nomapping"    # no groups configured on our side
DENY_OVERAGE = "groups_overage"  # the provider sent a claim reference, not the list

DEFAULT_SCOPES = "openid profile email"
DEFAULT_GROUPS_CLAIM = "groups"

# Routes an analyst may write to (prefix match). Everything else that
# mutates is admin-only; reads are open to every profile.
ANALYST_WRITE_PREFIXES = ("/incidents/",)
READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


# ----------------------------------------------------------------------------
# Profiles
# ----------------------------------------------------------------------------


def normalize_role(role: Any) -> str:
    """Map any stored/legacy role string to one of ``ROLES`` (least
    privilege when unknown)."""
    value = str(role or "").strip().lower()
    if value == ROLE_READONLY:
        return ROLE_AUDITOR
    return value if value in ROLES else ROLE_AUDITOR


def is_allowed(role: Any, method: str, path: str) -> bool:
    """The permission matrix: may *role* perform *method* on *path*?"""
    role = normalize_role(role)
    if method.upper() in READ_METHODS:
        return True
    if path.startswith("/auth/"):
        return True
    if role == ROLE_ADMIN:
        return True
    if role == ROLE_ANALYST:
        return any(path.startswith(prefix) for prefix in ANALYST_WRITE_PREFIXES)
    return False


def deny_message(role: Any) -> str:
    role = normalize_role(role)
    if role == ROLE_ANALYST:
        return (
            "Tu perfil es Analista: podés aprobar o rechazar acciones sobre incidentes, "
            "pero no cambiar la configuración de la plataforma."
        )
    return "Tu perfil es Auditor: podés ver todo el panel, pero no ejecutar acciones ni cambiar la configuración."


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
    """Validate a signed session token. Returns the payload dict or ``None``
    on a missing/malformed token, a bad signature, or an expired ``exp``."""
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
    """A group list (comma/space/semicolon separated, or a real list) as a
    lowercased set. Group identifiers are case-insensitive everywhere they
    are GUIDs or DNs; compared as-is, a copy/paste in another case would
    log the person in with no profile and nothing would say why."""
    if isinstance(value, (list, tuple, set)):
        raw = value
    else:
        raw = str(value or "").replace(";", ",").replace(" ", ",").split(",")
    return {str(g).strip().lower() for g in raw if str(g).strip()}


def _normalize_ldap_groups(value) -> set[str]:
    """LDAP group lists: a DN contains commas and spaces, so entries are
    separated by semicolons or newlines only. Lowercased for the same
    reason as ``_normalize_groups``."""
    if isinstance(value, (list, tuple, set)):
        raw = value
    else:
        raw = str(value or "").replace("\n", ";").split(";")
    return {str(g).strip().lower() for g in raw if str(g).strip()}


def _split_list(value) -> list[str]:
    if isinstance(value, (list, tuple, set)):
        return [str(v).strip() for v in value if str(v).strip()]
    return [part.strip() for part in str(value or "").replace(";", ",").split(",") if part.strip()]


# ----------------------------------------------------------------------------
# Configuration
# ----------------------------------------------------------------------------

#: Every setting the manager reads, with the environment variable that
#: pre-fills it, whether it is a secret, and a description for the UI.
#: ``AUTH_LDAP_*`` fall back to the AD plugin's ``LDAP_*`` -- same directory.
AUTH_SETTINGS_SCHEMA: list[dict] = [
    {"key": "auth_mode", "env": "AUTH_MODE", "default": MODE_BASIC, "group": "general",
     "description": "basic (usuario local), oidc (Entra ID / Okta / ADFS) o ldap (login contra el DC)."},
    {"key": "session_ttl_minutes", "env": "SESSION_TTL_MINUTES", "default": 480, "type": "integer", "group": "general",
     "description": "Duración de la sesión en minutos."},
    {"key": "api_public_url", "env": "API_PUBLIC_URL", "default": "", "group": "general",
     "description": "Dirección pública del panel; de ahí sale el redirect URI de OIDC y el flag Secure de la cookie."},
    {"key": "session_secret", "env": "SESSION_SECRET", "default": "", "secret": True, "group": "general",
     "description": "Clave que firma la cookie de sesión (si está vacía se deriva del secreto del proveedor o de la contraseña local)."},
    {"key": "ui_auth_username", "env": "UI_AUTH_USERNAME", "default": "", "group": "basic",
     "description": "Usuario local (administrador). También es la cuenta de emergencia en modo oidc/ldap."},
    {"key": "ui_auth_password", "env": "UI_AUTH_PASSWORD", "default": "", "secret": True, "group": "basic",
     "description": "Contraseña del usuario local."},
    {"key": "oidc_provider", "env": "OIDC_PROVIDER", "default": "generic", "group": "oidc",
     "description": "entra, okta, adfs o generic (solo ayuda a completar endpoints y scopes)."},
    {"key": "oidc_issuer", "env": "OIDC_ISSUER", "default": "", "group": "oidc",
     "description": "Issuer del proveedor; de su /.well-known/openid-configuration salen los endpoints."},
    {"key": "oidc_tenant_id", "env": "OIDC_TENANT_ID", "default": "", "group": "oidc",
     "description": "Tenant (Entra ID) o realm; reemplaza {tenant} en las URLs."},
    {"key": "oidc_client_id", "env": "OIDC_CLIENT_ID", "default": "", "group": "oidc", "description": "Client ID de la aplicación registrada."},
    {"key": "oidc_client_secret", "env": "OIDC_CLIENT_SECRET", "default": "", "secret": True, "group": "oidc", "description": "Client secret."},
    {"key": "oidc_authorize_url", "env": "OIDC_AUTHORIZE_URL", "default": "", "group": "oidc",
     "description": "Endpoint authorize (vacío = se resuelve por discovery al probar)."},
    {"key": "oidc_token_url", "env": "OIDC_TOKEN_URL", "default": "", "group": "oidc",
     "description": "Endpoint token (vacío = se resuelve por discovery al probar)."},
    {"key": "oidc_jwks_uri", "env": "OIDC_JWKS_URI", "default": "", "group": "oidc",
     "description": "URL del JWKS para validar la firma del id_token (vacío = se resuelve por discovery del issuer). Requerido si configurás los endpoints a mano sin issuer."},
    {"key": "oidc_redirect_uri", "env": "OIDC_REDIRECT_URI", "default": "", "group": "oidc",
     "description": "Redirect URI registrado (vacío = <api_public_url>/auth/callback)."},
    {"key": "oidc_scopes", "env": "OIDC_SCOPES", "default": "", "group": "oidc", "description": "Scopes (vacío = los del preset)."},
    {"key": "oidc_groups_claim", "env": "OIDC_GROUPS_CLAIM", "default": "", "group": "oidc", "description": "Claim con los grupos (vacío = groups)."},
    {"key": "oidc_group_admins", "env": "OIDC_GROUP_ADMINS", "default": "", "group": "oidc", "description": "Grupo(s) → Administrador (ids o nombres, separados por coma)."},
    {"key": "oidc_group_analysts", "env": "OIDC_GROUP_ANALYSTS", "default": "", "group": "oidc", "description": "Grupo(s) → Analista."},
    {"key": "oidc_group_auditors", "env": "OIDC_GROUP_AUDITORS", "default": "", "group": "oidc", "description": "Grupo(s) → Auditor."},
    {"key": "ldap_host", "env": "AUTH_LDAP_HOST", "fallback_env": "LDAP_HOST", "default": "", "group": "ldap", "description": "Controlador de dominio."},
    {"key": "ldap_port", "env": "AUTH_LDAP_PORT", "fallback_env": "LDAP_PORT", "default": 389, "type": "integer", "group": "ldap", "description": "389 (STARTTLS) o 636 (LDAPS)."},
    {"key": "ldap_use_ssl", "env": "AUTH_LDAP_USE_SSL", "default": False, "type": "boolean", "group": "ldap", "description": "LDAPS directo (puerto 636)."},
    {"key": "ldap_use_starttls", "env": "AUTH_LDAP_USE_STARTTLS", "fallback_env": "LDAP_USE_STARTTLS", "default": True, "type": "boolean", "group": "ldap", "description": "STARTTLS antes del bind."},
    {"key": "ldap_validate_tls", "env": "AUTH_LDAP_VALIDATE_TLS", "fallback_env": "LDAP_VALIDATE_TLS", "default": True, "type": "boolean", "group": "ldap", "description": "Validar el certificado del DC."},
    {"key": "ldap_base_dn", "env": "AUTH_LDAP_BASE_DN", "fallback_env": "LDAP_BASE_DN", "default": "", "group": "ldap", "description": "Base de búsqueda, ej. DC=empresa,DC=local."},
    {"key": "ldap_bind_dn", "env": "AUTH_LDAP_BIND_DN", "fallback_env": "LDAP_BIND_DN", "default": "", "group": "ldap", "description": "Cuenta de servicio que busca usuarios y grupos."},
    {"key": "ldap_bind_password", "env": "AUTH_LDAP_BIND_PASSWORD", "fallback_env": "LDAP_BIND_PASSWORD", "default": "", "secret": True, "group": "ldap", "description": "Contraseña de la cuenta de servicio."},
    {"key": "ldap_user_attribute", "env": "AUTH_LDAP_USER_ATTRIBUTE", "default": "sAMAccountName", "group": "ldap", "description": "Atributo con el que se identifica el usuario al entrar (sAMAccountName o userPrincipalName)."},
    {"key": "ldap_group_admins", "env": "AUTH_LDAP_GROUP_ADMINS", "default": "", "group": "ldap", "description": "Grupo(s) → Administrador: DN o nombre (sAMAccountName), separados por punto y coma."},
    {"key": "ldap_group_analysts", "env": "AUTH_LDAP_GROUP_ANALYSTS", "default": "", "group": "ldap", "description": "Grupo(s) → Analista (DN o nombre; punto y coma entre varios)."},
    {"key": "ldap_group_auditors", "env": "AUTH_LDAP_GROUP_AUDITORS", "default": "", "group": "ldap", "description": "Grupo(s) → Auditor (DN o nombre; punto y coma entre varios)."},
    {"key": "ldap_timeout", "env": "AUTH_LDAP_TIMEOUT", "fallback_env": "LDAP_TIMEOUT", "default": 10, "type": "integer", "group": "ldap", "description": "Timeout en segundos."},
]

SECRET_SETTINGS = frozenset(s["key"] for s in AUTH_SETTINGS_SCHEMA if s.get("secret"))


def _coerce(value: Any, declared: str | None) -> Any:
    if declared == "boolean":
        if isinstance(value, bool):
            return value
        return str(value).strip().lower() in ("1", "true", "yes", "on")
    if declared == "integer":
        try:
            return int(value)
        except (TypeError, ValueError):
            return value
    return value


def config_from_env() -> dict:
    """The manager's config dict from the environment -- the one place that
    names the auth environment variables, so a deployment's checklist is
    this function. ``readonly`` groups (``OIDC_GROUP_READONLY``) are folded
    into auditors."""
    cfg: dict = {}
    for spec in AUTH_SETTINGS_SCHEMA:
        raw = os.environ.get(spec["env"], "")
        if raw == "" and spec.get("fallback_env"):
            raw = os.environ.get(spec["fallback_env"], "")
        cfg[spec["key"]] = _coerce(raw, spec.get("type")) if raw != "" else spec["default"]
    legacy = os.environ.get("OIDC_GROUP_READONLY", "")
    if legacy and not cfg.get("oidc_group_auditors"):
        cfg["oidc_group_auditors"] = legacy
    return cfg


def merge_config(base: dict, override: dict | None) -> dict:
    """Operator-stored settings over the environment config; an empty value
    in the override means "not set here", never "blank the env value"."""
    merged = dict(base)
    for spec in AUTH_SETTINGS_SCHEMA:
        key = spec["key"]
        if not (override and key in override):
            continue
        raw = override[key]
        if raw in (None, ""):
            continue
        # A secret field left at the redaction mask means "keep the stored
        # value", not "set the secret literally to ********" -- which would
        # collapse session_secret/client_secret/ldap_bind_password/ui_auth_
        # password to a known constant and make the session cookie forgeable.
        if key in SECRET_SETTINGS and isinstance(raw, str) and raw.strip() == "********":
            continue
        merged[key] = _coerce(raw, spec.get("type"))
    if override and override.get("oidc_group_readonly") and not override.get("oidc_group_auditors"):
        merged["oidc_group_auditors"] = override["oidc_group_readonly"]
    return merged


def redact_config(cfg: dict) -> dict:
    return {k: ("********" if k in SECRET_SETTINGS and v else v) for k, v in cfg.items()}


# ----------------------------------------------------------------------------
# OIDC discovery
# ----------------------------------------------------------------------------


async def discover_oidc(issuer: str, timeout: float = 10.0) -> dict:
    """Fetch ``<issuer>/.well-known/openid-configuration`` and return the
    endpoints the manager needs. Raises with a readable reason."""
    base = issuer.rstrip("/")
    url = f"{base}/.well-known/openid-configuration"
    async with httpx.AsyncClient(timeout=timeout) as client:
        resp = await client.get(url)
    if resp.status_code != 200:
        raise RuntimeError(f"HTTP {resp.status_code} al leer {url}")
    doc = resp.json()
    authorize = doc.get("authorization_endpoint")
    token = doc.get("token_endpoint")
    if not authorize or not token:
        raise RuntimeError("el documento de discovery no trae authorization_endpoint/token_endpoint")
    return {
        "authorize_url": authorize,
        "token_url": token,
        "jwks_uri": doc.get("jwks_uri"),
        "issuer": doc.get("issuer", base),
        "scopes_supported": doc.get("scopes_supported", []),
        "claims_supported": doc.get("claims_supported", []),
    }


# ----------------------------------------------------------------------------
# LDAP directory (login + group membership)
# ----------------------------------------------------------------------------


class LdapDirectory:
    """The few directory operations the ``ldap`` mode needs, over ldap3.

    Synchronous (ldap3 is); callers run it in a worker thread. Replaced by
    a fake in tests. Group membership uses AD's transitive matching rule
    (``1.2.840.113556.1.4.1941``) so nested groups count; on a directory
    without that rule it falls back to direct ``memberOf``.
    """

    TRANSITIVE_MEMBER = "member:1.2.840.113556.1.4.1941:"

    def __init__(self, cfg: dict) -> None:
        self.cfg = cfg

    def _server(self):
        from ldap3 import ALL, Server, Tls

        tls = Tls(validate=ssl.CERT_REQUIRED if self.cfg.get("ldap_validate_tls", True) else ssl.CERT_NONE)
        return Server(
            self.cfg["ldap_host"],
            port=int(self.cfg.get("ldap_port") or 389),
            use_ssl=bool(self.cfg.get("ldap_use_ssl")),
            get_info=ALL,
            tls=tls,
            connect_timeout=int(self.cfg.get("ldap_timeout") or 10),
        )

    def _connect(self, user: str, password: str):
        from ldap3 import SIMPLE, Connection
        from ldap3.core.exceptions import LDAPException

        conn = Connection(
            self._server(), user=user, password=password, authentication=SIMPLE,
            auto_bind=False, receive_timeout=int(self.cfg.get("ldap_timeout") or 10),
        )
        conn.open()
        if self.cfg.get("ldap_use_starttls", True) and not self.cfg.get("ldap_use_ssl"):
            if not conn.start_tls():
                raise LDAPException(f"STARTTLS failed: {conn.result}")
        if not conn.bind():
            raise LDAPException(f"Bind failed: {conn.result.get('description', conn.result)}")
        return conn

    def find_user(self, username: str) -> dict | None:
        """Locate *username* with the service account: its DN and display
        attributes, or ``None`` when it does not exist."""
        from ldap3.utils.conv import escape_filter_chars

        # The configured attribute first, but an operator may type either
        # form (jperez / jperez@empresa.local) -- and built-in accounts such
        # as Administrator often carry no userPrincipalName at all -- so the
        # lookup accepts sAMAccountName or UPN, plus the local part of a UPN.
        attr = self.cfg.get("ldap_user_attribute") or "sAMAccountName"
        safe = escape_filter_chars(username)
        alternatives = [f"({attr}={safe})", f"(sAMAccountName={safe})", f"(userPrincipalName={safe})"]
        if "@" in username:
            alternatives.append(f"(sAMAccountName={escape_filter_chars(username.split('@', 1)[0])})")
        conn = self._connect(self.cfg["ldap_bind_dn"], self.cfg.get("ldap_bind_password") or "")
        try:
            conn.search(
                self.cfg["ldap_base_dn"],
                f"(&(objectClass=user)(|{''.join(alternatives)}))",
                attributes=["distinguishedName", "displayName", "userPrincipalName", "sAMAccountName", "memberOf"],
            )
            if not conn.entries:
                return None
            entry = conn.entries[0]
            return {
                "dn": str(entry.entry_dn),
                "name": str(entry.displayName) if "displayName" in entry else "",
                "upn": str(entry.userPrincipalName) if "userPrincipalName" in entry else "",
                "sam": str(entry.sAMAccountName) if "sAMAccountName" in entry else username,
                "member_of": [str(g) for g in (entry.memberOf.values if "memberOf" in entry else [])],
            }
        finally:
            conn.unbind()

    def check_password(self, user_dn: str, password: str) -> bool:
        from ldap3.core.exceptions import LDAPException

        if not password:
            return False
        try:
            conn = self._connect(user_dn, password)
        except LDAPException:
            return False
        conn.unbind()
        return True

    def groups_of(self, user_dn: str, direct: list[str]) -> list[dict]:
        """Every group the user is in, nested included: ``[{dn, name}]``."""
        from ldap3.utils.conv import escape_filter_chars

        conn = self._connect(self.cfg["ldap_bind_dn"], self.cfg.get("ldap_bind_password") or "")
        try:
            ok = conn.search(
                self.cfg["ldap_base_dn"],
                f"(&(objectClass=group)({self.TRANSITIVE_MEMBER}={escape_filter_chars(user_dn)}))",
                attributes=["distinguishedName", "cn", "sAMAccountName"],
            )
            if ok and conn.entries:
                return [
                    {"dn": str(e.entry_dn), "name": str(e.sAMAccountName) if "sAMAccountName" in e else str(e.cn)}
                    for e in conn.entries
                ]
        finally:
            conn.unbind()
        # Fallback: direct memberOf only (non-AD directories).
        return [{"dn": dn, "name": dn.split(",", 1)[0].split("=", 1)[-1]} for dn in direct]

    def service_bind(self) -> str:
        """Prove the service account can bind; returns the server's vendor."""
        conn = self._connect(self.cfg["ldap_bind_dn"], self.cfg.get("ldap_bind_password") or "")
        try:
            info = conn.server.info
            return str(getattr(info, "vendor_name", None) or "LDAP")
        finally:
            conn.unbind()


# ----------------------------------------------------------------------------
# The manager
# ----------------------------------------------------------------------------


class AuthManager:
    """Authentication manager -- local user, OIDC and LDAP, one session cookie."""

    def __init__(self, config: dict, directory_factory: Any = None):
        self.config = config or {}
        cfg = self.config
        # An unknown mode (a typo in AUTH_MODE) is kept as-is and never
        # enables anything -- failing closed beats silently becoming basic.
        self.mode = (cfg.get("auth_mode") or MODE_BASIC).lower()
        self.basic_user = cfg.get("ui_auth_username", "") or ""
        self.basic_pass = cfg.get("ui_auth_password", "") or ""

        self.provider = str(cfg.get("oidc_provider") or "generic").lower()
        self.issuer = (cfg.get("oidc_issuer", "") or "").rstrip("/")
        self.tenant_id = cfg.get("oidc_tenant_id", "") or ""
        self.client_id = cfg.get("oidc_client_id", "") or ""
        self.client_secret = cfg.get("oidc_client_secret", "") or ""
        self.authorize_url = self._expand(cfg.get("oidc_authorize_url", "") or "")
        self.token_url = self._expand(cfg.get("oidc_token_url", "") or "")
        self.jwks_uri = self._expand(cfg.get("oidc_jwks_uri", "") or "")
        # OIDC discovery + JWKS caches (1h), so the id_token signature check in
        # exchange_code doesn't refetch on every login.
        self._disc_cache: dict | None = None
        self._disc_at: float = 0.0
        self._jwks_cache: dict | None = None
        self._jwks_at: float = 0.0
        self.scopes = cfg.get("oidc_scopes") or DEFAULT_SCOPES
        self.groups_claim = cfg.get("oidc_groups_claim") or DEFAULT_GROUPS_CLAIM
        self.groups_admin = _normalize_groups(cfg.get("oidc_group_admins", ""))
        self.groups_analyst = _normalize_groups(cfg.get("oidc_group_analysts", ""))
        self.groups_auditor = _normalize_groups(cfg.get("oidc_group_auditors", "")) | _normalize_groups(
            cfg.get("oidc_group_readonly", "")
        )
        self.public_url = (cfg.get("api_public_url", "") or "").rstrip("/")
        self.redirect_uri = cfg.get("oidc_redirect_uri", "") or (
            f"{self.public_url}/auth/callback" if self.public_url else ""
        )

        self.ldap_groups_admin = _normalize_ldap_groups(cfg.get("ldap_group_admins", ""))
        self.ldap_groups_analyst = _normalize_ldap_groups(cfg.get("ldap_group_analysts", ""))
        self.ldap_groups_auditor = _normalize_ldap_groups(cfg.get("ldap_group_auditors", ""))
        self._directory_factory = directory_factory or LdapDirectory

        self.session_key = (
            cfg.get("session_secret", "") or self.client_secret or cfg.get("ldap_bind_password", "") or self.basic_pass
        )
        self.session_ttl = int(cfg.get("session_ttl_minutes") or 480) * 60

    # ---- configuration state -------------------------------------------------

    def _expand(self, url: str) -> str:
        if not url:
            return ""
        return (
            url.replace("{tenant}", self.tenant_id)
            .replace("{realm}", self.tenant_id)
            .replace("{issuer}", getattr(self, "issuer", "") or "")
        )

    @property
    def basic_configured(self) -> bool:
        return bool(self.basic_user and self.basic_pass)

    @property
    def oidc_configured(self) -> bool:
        return bool(self.authorize_url and self.token_url and self.client_id and self.session_key)

    @property
    def ldap_configured(self) -> bool:
        return bool(
            self.config.get("ldap_host") and self.config.get("ldap_base_dn")
            and self.config.get("ldap_bind_dn") and self.session_key
        )

    @property
    def is_enabled(self) -> bool:
        if self.mode == MODE_OIDC:
            return self.oidc_configured
        if self.mode == MODE_LDAP:
            return self.ldap_configured
        if self.mode == MODE_BASIC:
            return self.basic_configured
        return False

    @property
    def password_login(self) -> bool:
        """Whether the login page should show a username/password form."""
        return self.mode in (MODE_BASIC, MODE_LDAP) or self.basic_configured

    @property
    def cookie_secure(self) -> bool:
        return self.public_url.lower().startswith("https")

    @property
    def group_mapping_configured(self) -> bool:
        if self.mode == MODE_LDAP:
            return bool(self.ldap_groups_admin or self.ldap_groups_analyst or self.ldap_groups_auditor)
        return bool(self.groups_admin or self.groups_analyst or self.groups_auditor)

    def missing_settings(self) -> str:
        return (
            "For basic mode set UI_AUTH_USERNAME and UI_AUTH_PASSWORD; for oidc mode set "
            "OIDC_ISSUER (or OIDC_AUTHORIZE_URL and OIDC_TOKEN_URL), OIDC_CLIENT_ID, "
            "OIDC_CLIENT_SECRET and the group mapping; for ldap mode set AUTH_LDAP_HOST, "
            "AUTH_LDAP_BASE_DN, AUTH_LDAP_BIND_DN, AUTH_LDAP_BIND_PASSWORD and the group mapping"
            + (f" (auth_mode={self.mode!r} is not one of {', '.join(MODES)})" if self.mode not in MODES else "")
            + "."
        )

    # ---- authentication of a request -----------------------------------------

    async def authenticate(self, request: Request) -> dict:
        """The user behind *request*, or an HTTPException. Fails closed."""
        if not self.is_enabled:
            logger.error("auth_not_configured", mode=self.mode)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=(
                    f"Authentication is not configured (auth_mode={self.mode!r}), so every "
                    f"request is denied. {self.missing_settings()}"
                ),
            )
        if self.mode == MODE_BASIC:
            return await self._auth_basic(request)
        # oidc / ldap: a session, or the local account as break-glass.
        credentials = await security(request)
        if credentials and self.basic_configured:
            if self._basic_matches(credentials.username, credentials.password):
                return {"username": credentials.username, "name": "", "role": ROLE_ADMIN}
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
        return self._auth_oidc(request)

    async def _auth_basic(self, request: Request) -> dict:
        """basic mode: a valid session cookie, or HTTP Basic credentials."""
        data = verify_session(request.cookies.get(SESSION_COOKIE), self.session_key)
        if data:
            return self._user_from_session(data)
        credentials = await security(request)
        if not credentials:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication required",
                headers=basic_challenge(request),
            )
        if not self._basic_matches(credentials.username, credentials.password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers=basic_challenge(request),
            )
        # The single-operator deployment: that operator IS the administrator.
        return {"username": credentials.username, "name": "", "role": ROLE_ADMIN}

    def _auth_oidc(self, request: Request) -> dict:
        """oidc/ldap modes: the signed session cookie, or 401 (which sends a
        browser to the login page)."""
        data = verify_session(request.cookies.get(SESSION_COOKIE), self.session_key)
        if not data:
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="No valid session")
        return self._user_from_session(data)

    def _basic_matches(self, username: str, password: str) -> bool:
        return secrets.compare_digest(username or "", self.basic_user) and secrets.compare_digest(
            password or "", self.basic_pass
        )

    def _user_from_session(self, data: dict) -> dict:
        # A session with no role is the LEAST privileged profile, never admin.
        return {
            "username": data.get("upn") or (self.basic_user if self.mode == MODE_BASIC else "unknown"),
            "name": data.get("name", ""),
            "role": normalize_role(data.get("role")),
        }

    async def login_with_password(self, username: str, password: str) -> dict:
        """Username/password login for the login form: the local account
        (any mode) or, in ``ldap`` mode, the directory. Returns the user
        dict or raises 401 with the reason."""
        if self.basic_configured and self._basic_matches(username, password):
            return {"username": username, "name": "", "role": ROLE_ADMIN}
        if self.mode == MODE_LDAP and self.ldap_configured:
            return await self.ldap_login(username, password)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Usuario o contraseña incorrectos.")

    # ---- profiles --------------------------------------------------------------

    def _resolve(self, groups: set[str], admins: set[str], analysts: set[str], auditors: set[str]) -> tuple[str | None, str | None]:
        if not (admins or analysts or auditors):
            return None, DENY_NO_MAPPING
        if groups & admins:
            return ROLE_ADMIN, None
        if groups & analysts:
            return ROLE_ANALYST, None
        if groups & auditors:
            return ROLE_AUDITOR, None
        return None, DENY_NO_GROUP

    def resolve_role(self, claims: dict) -> tuple[str | None, str | None]:
        """The profile these OIDC claims earn, or ``(None, reason)``."""
        if not (self.groups_admin or self.groups_analyst or self.groups_auditor):
            return None, DENY_NO_MAPPING
        if not claims.get(self.groups_claim) and (claims.get("_claim_names") or claims.get("_claim_sources")):
            return None, DENY_OVERAGE
        groups = _normalize_groups(claims.get(self.groups_claim) or [])
        return self._resolve(groups, self.groups_admin, self.groups_analyst, self.groups_auditor)

    def resolve_ldap_role(self, groups: list[dict]) -> tuple[str | None, str | None]:
        """The profile these directory groups (``[{dn, name}]``) earn --
        matched by DN or by name, case-insensitively."""
        names = {g["dn"].lower() for g in groups} | {g["name"].lower() for g in groups}
        return self._resolve(names, self.ldap_groups_admin, self.ldap_groups_analyst, self.ldap_groups_auditor)

    # ---- LDAP -------------------------------------------------------------------

    async def ldap_login(self, username: str, password: str) -> dict:
        directory = self._directory_factory(self.config)
        try:
            found = await asyncio.to_thread(directory.find_user, username)
        except Exception as exc:  # noqa: BLE001 -- directory unreachable / service bind failed
            logger.error("ldap_login_directory_error", error=str(exc))
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail=f"No se pudo consultar el directorio: {exc}") from exc
        if not found or not await asyncio.to_thread(directory.check_password, found["dn"], password):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Usuario o contraseña incorrectos.")
        groups = await asyncio.to_thread(directory.groups_of, found["dn"], found.get("member_of") or [])
        role, reason = self.resolve_ldap_role(groups)
        if role is None:
            logger.warning("ldap_login_denied", user=username, reason=reason)
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=reason)
        return {"username": found.get("upn") or found.get("sam") or username, "name": found.get("name", ""),
                "role": role}

    async def ldap_probe(self, test_username: str = "", test_password: str = "") -> dict:
        """Settings-page test: service bind, group lookup and, optionally,
        a full login for one user reporting the profile they would get."""
        directory = self._directory_factory(self.config)
        parts: list[str] = []
        try:
            vendor = await asyncio.to_thread(directory.service_bind)
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "detail": f"Bind de la cuenta de servicio falló: {exc}"}
        parts.append(f"bind de servicio ok ({vendor})")
        if not self.group_mapping_configured:
            return {"success": False, "detail": "; ".join(parts) + "; falta mapear al menos un grupo a un perfil"}
        if test_username:
            try:
                user = await self.ldap_login(test_username, test_password)
            except HTTPException as exc:
                return {"success": False, "detail": "; ".join(parts) + f"; prueba con {test_username}: {exc.detail}"}
            parts.append(f"{test_username} entraría como {ROLE_LABELS[user['role']]}")
        return {"success": True, "detail": "; ".join(parts)}

    # ---- OIDC -------------------------------------------------------------------

    def build_authorize_url(self, state: str, nonce: str = "") -> str:
        params = {
            "client_id": self.client_id,
            "response_type": "code",
            "redirect_uri": self.redirect_uri,
            "response_mode": "query",
            "scope": self.scopes,
            "state": state,
        }
        if nonce:
            params["nonce"] = nonce
        return f"{self.authorize_url}?{urlencode(params)}"

    async def exchange_code(self, code: str, nonce: str | None = None) -> dict:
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
        return await self._validate_id_token(id_token, nonce)

    # ---- id_token validation (JWKS signature + iss/aud/exp/nonce) -----------

    _OIDC_CACHE_TTL = 3600

    async def _discovery(self) -> dict:
        """Cached (1h) OIDC discovery document. ``{}`` without an issuer."""
        if not self.issuer:
            return {}
        now = time.time()
        if self._disc_cache is not None and (now - self._disc_at) < self._OIDC_CACHE_TTL:
            return self._disc_cache
        self._disc_cache = await discover_oidc(self.issuer)
        self._disc_at = now
        return self._disc_cache

    async def _jwks_source(self) -> str:
        if self.jwks_uri:
            return self.jwks_uri
        uri = (await self._discovery()).get("jwks_uri")
        if not uri:
            raise ValueError("no hay jwks_uri para validar el id_token (configurá el issuer para discovery o oidc_jwks_uri)")
        return uri

    async def _expected_issuer(self) -> str:
        return (await self._discovery()).get("issuer") or self.issuer

    async def _get_jwks(self, force: bool = False) -> dict:
        now = time.time()
        if not force and self._jwks_cache is not None and (now - self._jwks_at) < self._OIDC_CACHE_TTL:
            return self._jwks_cache
        uri = await self._jwks_source()
        async with httpx.AsyncClient(timeout=10) as client:
            resp = await client.get(uri)
            resp.raise_for_status()
            self._jwks_cache = resp.json()
            self._jwks_at = now
        return self._jwks_cache

    async def _validate_id_token(self, id_token: str, nonce: str | None) -> dict:
        """Fully validate the id_token: RS256 signature against the provider's
        JWKS, exact ``iss``, ``aud == client_id``, ``exp``, and the ``nonce``.

        This is the real authorization input (the group claim decides the role),
        so it must not be trusted unverified. Any failure raises -> the callback
        denies the login. Refuses when there is no JWKS source rather than
        falling back to an unverified decode."""
        header = jwt.get_unverified_header(id_token)
        kid = header.get("kid")
        jwks = await self._get_jwks()
        jwk = next((k for k in (jwks.get("keys") or []) if k.get("kid") == kid), None)
        if jwk is None:  # key rotation -> refresh once
            jwks = await self._get_jwks(force=True)
            jwk = next((k for k in (jwks.get("keys") or []) if k.get("kid") == kid), None)
        if jwk is None:
            raise ValueError("ninguna clave del JWKS coincide con el kid del id_token")
        claims = jwt.decode(
            id_token,
            jwt.PyJWK(jwk).key,
            algorithms=["RS256"],
            audience=self.client_id,
            issuer=await self._expected_issuer(),
            options={"require": ["exp", "iat", "aud", "iss"]},
        )
        if nonce is not None and claims.get("nonce") != nonce:
            raise ValueError("el nonce del id_token no coincide")
        return claims

    @staticmethod
    def _decode_id_token(id_token: str) -> dict:
        """UNVERIFIED claim decode -- debug/inspection only, NEVER the auth path
        (which uses ``_validate_id_token``). Kept for tooling that needs to read
        a token's claims without a key."""
        parts = id_token.split(".")
        if len(parts) < 2:
            raise ValueError("malformed id_token")
        return json.loads(_b64d(parts[1]))

    async def oidc_probe(self) -> dict:
        """Settings-page test: discovery (or the configured endpoints) and the
        group mapping. Cannot prove the client secret without a login."""
        if not self.client_id:
            return {"success": False, "detail": "Falta el client id."}
        if self.issuer:
            try:
                found = await discover_oidc(self.issuer)
            except Exception as exc:  # noqa: BLE001
                return {"success": False, "detail": f"Discovery falló en {self.issuer}: {exc}"}
            detail = f"discovery ok: authorize={found['authorize_url']}"
            resolved = {"oidc_authorize_url": found["authorize_url"], "oidc_token_url": found["token_url"]}
        elif self.authorize_url and self.token_url:
            detail = "endpoints configurados a mano (sin discovery)"
            resolved = {}
        else:
            return {"success": False, "detail": "Falta el issuer (o los endpoints authorize/token)."}
        if not self.group_mapping_configured:
            return {"success": False, "detail": detail + "; falta mapear al menos un grupo a un perfil"}
        if not self.redirect_uri:
            return {"success": False, "detail": detail + "; falta api_public_url (de ahí sale el redirect URI)"}
        return {"success": True, "detail": detail + f"; redirect URI: {self.redirect_uri}", "resolved": resolved}

    # ---- sessions ---------------------------------------------------------------

    def make_basic_session_token(self, username: str) -> str:
        return sign_session({"upn": username, "name": username, "role": ROLE_ADMIN,
                             "exp": time.time() + self.session_ttl}, self.session_key)

    def make_user_session_token(self, user: dict) -> str:
        return sign_session({"upn": user.get("username", ""), "name": user.get("name", ""),
                             "role": normalize_role(user.get("role")),
                             "exp": time.time() + self.session_ttl}, self.session_key)

    @staticmethod
    def upn_from_claims(claims: dict) -> str:
        return (
            claims.get("preferred_username") or claims.get("upn") or claims.get("email")
            or claims.get("sub") or "unknown"
        )

    def make_session_token(self, claims: dict, role: str = ROLE_AUDITOR) -> str:
        """Session from id_token claims; *role* already resolved. The default
        is the least privileged profile."""
        return sign_session({"upn": self.upn_from_claims(claims), "name": claims.get("name", ""),
                             "role": normalize_role(role),
                             "exp": time.time() + self.session_ttl}, self.session_key)

    def get_current_user(self):
        return self.authenticate
