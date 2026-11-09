"""Microsoft Graph client for the Entra ID enricher -- the cloud analogue of
``plugins/ad/ldap_client.py``.

Client-credentials token, user lookup and group membership over HTTPS. It is
SYNCHRONOUS (``httpx.Client``) on purpose: the enricher calls it from a worker
thread (``asyncio.to_thread``) and ``api/lists.py`` invokes ``list_members``
through ``asyncio.to_thread`` as well -- the same discipline
``plugins/ad/ldap_client.py`` follows with blocking ``ldap3``.

Zero vendor SDK: Entra ID is reached through the documented Graph REST
endpoints, so there is no ``msal``/``azure-identity`` dependency to pin or
audit. Only ``application`` permissions (``User.Read.All`` / ``Group.Read.All``
or ``Directory.Read.All``, admin-consented) are needed -- an enricher reads,
it never writes.

Tests seam: all HTTP goes through ``_token`` and ``_graph_get``, so a test
monkeypatches those two and never touches the network (see
``tests/test_entra_plugin.py``).
"""

from __future__ import annotations

import re
from typing import Optional

import httpx
from pydantic import BaseModel, ConfigDict, Field

# A directory-object GUID (a group id), to tell it apart from a displayName.
_GUID = re.compile(r"^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$")

# The user attributes we pull. ``onPremisesSamAccountName`` is present for
# accounts synced from an on-prem AD, so an incident whose ``user`` is a bare
# sAMAccountName still resolves against a hybrid tenant.
USER_SELECT = "id,userPrincipalName,displayName,mail,department,jobTitle,accountEnabled,onPremisesSamAccountName"


class EntraConfig(BaseModel):
    """Connection settings for a Microsoft Entra ID tenant (Graph)."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(default="")
    client_id: str = Field(default="")
    client_secret: str = Field(default="")
    authority: str = Field(default="https://login.microsoftonline.com")
    graph_base: str = Field(default="https://graph.microsoft.com/v1.0")
    timeout: int = Field(default=10)


def _token(cfg: EntraConfig) -> str:
    """A client-credentials access token for Graph, or raise with the reason."""
    if not (cfg.tenant_id and cfg.client_id and cfg.client_secret):
        raise RuntimeError("faltan tenant_id, client_id o client_secret")
    url = f"{cfg.authority.rstrip('/')}/{cfg.tenant_id}/oauth2/v2.0/token"
    with httpx.Client(timeout=cfg.timeout) as client:
        resp = client.post(
            url,
            data={
                "grant_type": "client_credentials",
                "client_id": cfg.client_id,
                "client_secret": cfg.client_secret,
                "scope": "https://graph.microsoft.com/.default",
            },
        )
        resp.raise_for_status()
        token = resp.json().get("access_token")
    if not token:
        raise RuntimeError("Microsoft Graph no devolvió access_token")
    return str(token)


def _graph_get(cfg: EntraConfig, token: str, url: str, params: Optional[dict] = None) -> dict:
    """GET a Graph resource. *url* may be a path (joined onto ``graph_base``)
    or an absolute ``@odata.nextLink``. A 404 returns ``{}`` ("not found"),
    never raises -- a missing user is a normal answer, not an error."""
    full = url if url.startswith("http") else f"{cfg.graph_base.rstrip('/')}/{url.lstrip('/')}"
    with httpx.Client(timeout=cfg.timeout) as client:
        resp = client.get(full, headers={"Authorization": f"Bearer {token}"}, params=params)
        if resp.status_code == 404:
            return {}
        resp.raise_for_status()
        return resp.json()


def _escape(value: str) -> str:
    """Escape a single quote for an OData ``$filter`` string literal."""
    return str(value or "").replace("'", "''")


def _user_groups(cfg: EntraConfig, token: str, user_id: str) -> list[str]:
    """Display names of the groups the user is in (transitive). Best-effort:
    a permissions gap here degrades to no groups, not a failed enrichment."""
    try:
        res = _graph_get(
            cfg, token,
            f"/users/{user_id}/transitiveMemberOf/microsoft.graph.group",
            params={"$select": "displayName", "$top": "999"},
        )
    except Exception:  # noqa: BLE001 -- groups are a nice-to-have, not the lookup
        return []
    return [g.get("displayName") for g in (res.get("value") or []) if g.get("displayName")]


def _graph_patch(cfg: EntraConfig, token: str, path: str, body: dict) -> int:
    """PATCH a Graph resource; returns the HTTP status (never raises for a 4xx
    -- the caller maps 200/204 to ok and anything else to a clear message)."""
    full = f"{cfg.graph_base.rstrip('/')}/{path.lstrip('/')}"
    with httpx.Client(timeout=cfg.timeout) as client:
        resp = client.patch(
            full,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            json=body,
        )
        return resp.status_code


def _graph_post(cfg: EntraConfig, token: str, path: str) -> int:
    """POST to a Graph action endpoint (no body); returns the HTTP status."""
    full = f"{cfg.graph_base.rstrip('/')}/{path.lstrip('/')}"
    with httpx.Client(timeout=cfg.timeout) as client:
        resp = client.post(full, headers={"Authorization": f"Bearer {token}"})
        return resp.status_code


def _resolve_raw(cfg: EntraConfig, token: str, user: str) -> dict:
    """The raw Graph user object for *user* (UPN, email or bare sAMAccountName),
    or ``{}``. Shared by the enricher's ``get_user`` and the action's writes so
    both resolve an identity exactly the same way. The planner passes the UPN's
    local part as the account (``agents/narrator_planner.py``), so the
    ``mailNickname``/``onPremisesSamAccountName`` filter below is what lets a
    bare login resolve against a cloud tenant."""
    user = str(user or "").strip()
    if not user:
        return {}
    data: dict = {}
    if "@" in user:
        # URL-encode the account into the path segment -- `user` is derived from
        # alert data, so a crafted value (`a@b/../groups`, `a@b?$expand=...`)
        # must not be able to alter the Graph request target/params.
        from urllib.parse import quote as _quote
        data = _graph_get(cfg, token, f"/users/{_quote(user, safe='@')}", params={"$select": USER_SELECT})
    if not data.get("id"):
        filt = (
            f"userPrincipalName eq '{_escape(user)}' or "
            f"onPremisesSamAccountName eq '{_escape(user)}' or "
            f"mailNickname eq '{_escape(user)}'"
        )
        res = _graph_get(
            cfg, token, "/users",
            params={"$filter": filt, "$select": USER_SELECT, "$top": "1"},
        )
        vals = res.get("value") or []
        data = vals[0] if vals else {}
    return data


def get_user(cfg: EntraConfig, user: str) -> Optional[dict]:
    """Resolve *user* (a UPN, an email, or a bare sAMAccountName) to a directory
    account, or ``None`` if the tenant does not know it. The returned dict uses
    the SAME field names ``plugins/ad/ldap_client.ADUser`` exposes, so
    ``agents/enrichment_agent._user_context_from_account`` maps it with no
    vendor-specific branch."""
    user = str(user or "").strip()
    if not user:
        return None
    token = _token(cfg)
    data = _resolve_raw(cfg, token, user)
    if not data.get("id"):
        return None
    upn = data.get("userPrincipalName") or ""
    return {
        "sam": data.get("onPremisesSamAccountName") or upn.split("@", 1)[0],
        "upn": upn,
        "mail": data.get("mail") or upn,
        "display_name": data.get("displayName"),
        "department": data.get("department"),
        "title": data.get("jobTitle"),
        "manager": None,
        "member_of": _user_groups(cfg, token, data["id"]),
        "account_enabled": bool(data.get("accountEnabled", True)),
    }


def list_group_members(cfg: EntraConfig, group: str) -> list[str]:
    """UPNs (or sAMAccountNames) of the members of *group*, transitively.
    *group* is a group's displayName (``Domain Admins``) or its object id.
    Nested groups are included via Graph's ``transitiveMembers``. Raises on a
    missing group or a Graph error, so a dynamic-list sync records an honest
    reason (``api/lists.py``'s ``_sync``)."""
    group = str(group or "").strip()
    if not group:
        raise RuntimeError("grupo vacío")
    token = _token(cfg)
    group_id = group
    if not _GUID.match(group):
        res = _graph_get(
            cfg, token, "/groups",
            params={"$filter": f"displayName eq '{_escape(group)}'", "$select": "id", "$top": "1"},
        )
        vals = res.get("value") or []
        if not vals:
            raise RuntimeError(f"grupo no encontrado: {group}")
        group_id = vals[0]["id"]

    members: list[str] = []
    url: Optional[str] = f"/groups/{group_id}/transitiveMembers/microsoft.graph.user"
    params: Optional[dict] = {"$select": "userPrincipalName,onPremisesSamAccountName", "$top": "999"}
    while url:
        res = _graph_get(cfg, token, url, params=params)
        for m in res.get("value") or []:
            name = m.get("userPrincipalName") or m.get("onPremisesSamAccountName")
            if name:
                members.append(str(name))
        url = res.get("@odata.nextLink")  # absolute; carries its own params
        params = None
    return members


def probe(cfg: EntraConfig) -> str:
    """A cheap authenticated call (token + read the tenant's org) for the
    marketplace's "Probar": returns the organization's display name."""
    token = _token(cfg)
    org = _graph_get(cfg, token, "/organization", params={"$select": "displayName,id"})
    vals = org.get("value") or []
    if vals:
        return str(vals[0].get("displayName") or vals[0].get("id") or "Entra ID")
    return "Entra ID"


# --------------------------------------------------------------------------- #
# Containment actions (write). Ported from soc-albanesi's proven Entra client
# (the Albanesi deployment uses Entra for identity response): disable =
# ``accountEnabled:false``; the cloud "reset" is ``revokeSignInSessions``,
# which forces re-auth everywhere (a full credential reset for a cloud user
# needs an admin workflow). Both resolve the identity to the user's object id
# FIRST, so a bare login from the planner still targets the right account, and
# never raise -- a rejected or not-found write comes back as ``ok=False`` with
# a reason, exactly the discipline the executor expects.
# --------------------------------------------------------------------------- #
def disable_user(cfg: EntraConfig, user: str) -> dict:
    """Disable *user* by setting ``accountEnabled=false`` (needs the app's
    ``User.ReadWrite.All``). ``{ok, upn, message}``."""
    token = _token(cfg)
    data = _resolve_raw(cfg, token, user)
    uid = data.get("id")
    if not uid:
        return {"ok": False, "upn": None, "message": f"usuario no encontrado en Entra: {user}"}
    status = _graph_patch(cfg, token, f"/users/{uid}", {"accountEnabled": False})
    ok = status in (200, 204)
    return {
        "ok": ok,
        "upn": data.get("userPrincipalName"),
        "message": None if ok else f"Graph rechazó la deshabilitación (HTTP {status})",
    }


def revoke_sessions(cfg: EntraConfig, user: str) -> dict:
    """Revoke all of *user*'s refresh tokens (``revokeSignInSessions``), forcing
    re-authentication everywhere. ``{ok, upn, message}``."""
    token = _token(cfg)
    data = _resolve_raw(cfg, token, user)
    uid = data.get("id")
    if not uid:
        return {"ok": False, "upn": None, "message": f"usuario no encontrado en Entra: {user}"}
    status = _graph_post(cfg, token, f"/users/{uid}/revokeSignInSessions")
    ok = status in (200, 204)
    return {
        "ok": ok,
        "upn": data.get("userPrincipalName"),
        "message": None if ok else f"Graph rechazó la revocación de sesiones (HTTP {status})",
    }
