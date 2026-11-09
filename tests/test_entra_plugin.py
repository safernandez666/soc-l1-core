"""Entra ID enricher (``plugins/entra``). All HTTP is stubbed by monkeypatching
``graph_client._token`` / ``_graph_get`` -- no network, no vendor SDK, same
discipline ``tests/test_ad_*`` uses with ldap3's mock.

What these pin down:
- a user resolves by UPN (direct GET) and by bare sAMAccountName ($filter),
  and the mapped account uses the field names the enrichment agent reads;
- the ``{"ad_user": ...}`` shape maps onto ``user_context`` with no entra
  branch in the agent (the vendor-agnostic key contract);
- group membership resolves a displayName to an id and follows paging;
- ``test_connection`` reports Graph's own reason on failure, never raises.
"""

from __future__ import annotations

import asyncio

import pytest

from agents.enrichment_agent import _user_context_from_account
from plugins.entra import graph_client as gc
from plugins.entra.action import EntraActionPlugin
from plugins.entra.config import entra_config_from_env
from plugins.entra.enricher import EntraEnricherPlugin

CFG = gc.EntraConfig(tenant_id="t", client_id="c", client_secret="s")

# A resolver that answers the identity lookup every write does first. The
# action passes a bare login ("jdoe"), so resolution goes through the $filter.
def _resolves_jdoe(url, params):
    if url == "/users" and params and "$filter" in params:
        return {"value": [{"id": "u1", "userPrincipalName": "jdoe@lab.com"}]}
    if url.startswith("/users/") and "microsoft.graph.group" not in url:
        return {"id": "u1", "userPrincipalName": "jdoe@lab.com"}
    return {}


def _stub(monkeypatch, responder):
    """Install a fake token + a ``_graph_get`` driven by *responder(url, params)*."""
    monkeypatch.setattr(gc, "_token", lambda cfg: "tok")
    monkeypatch.setattr(gc, "_graph_get", lambda cfg, token, url, params=None: responder(url, params))


def test_get_user_by_upn_maps_the_agents_fields(monkeypatch):
    def responder(url, params):
        if url == "/users/jdoe@lab.com":
            return {"id": "u1", "userPrincipalName": "jdoe@lab.com", "displayName": "J Doe",
                    "mail": "jdoe@lab.com", "department": "IT", "jobTitle": "Admin",
                    "accountEnabled": True, "onPremisesSamAccountName": "jdoe"}
        if "transitiveMemberOf" in url:
            return {"value": [{"displayName": "Domain Admins"}, {"displayName": "VPN"}]}
        return {}
    _stub(monkeypatch, responder)

    acct = gc.get_user(CFG, "jdoe@lab.com")
    assert acct["sam"] == "jdoe" and acct["upn"] == "jdoe@lab.com"
    assert acct["display_name"] == "J Doe" and acct["account_enabled"] is True
    assert "Domain Admins" in acct["member_of"]
    # The whole point: the enrichment agent maps this with no entra-specific code.
    uc = _user_context_from_account(acct)
    assert uc["upn"] == "jdoe@lab.com" and uc["display_name"] == "J Doe" and uc["department"] == "IT"


def test_get_user_by_bare_sam_uses_the_filter(monkeypatch):
    seen = []

    def responder(url, params):
        seen.append(url)
        if url == "/users" and params and "$filter" in params:
            return {"value": [{"id": "u2", "userPrincipalName": "svc@lab.com", "displayName": "Svc",
                               "accountEnabled": False, "onPremisesSamAccountName": "svc"}]}
        if "transitiveMemberOf" in url:
            return {"value": []}
        return {}
    _stub(monkeypatch, responder)

    acct = gc.get_user(CFG, "svc")           # no '@' -> must go through $filter
    assert acct["upn"] == "svc@lab.com" and acct["account_enabled"] is False
    assert "/users" in seen


def test_get_user_unknown_returns_none(monkeypatch):
    _stub(monkeypatch, lambda url, params: {"value": []})
    assert gc.get_user(CFG, "nadie@lab.com") is None


def test_list_group_members_resolves_name_and_follows_paging(monkeypatch):
    def responder(url, params):
        if url == "/groups":
            return {"value": [{"id": "g1"}]}
        if url.endswith("/transitiveMembers/microsoft.graph.user"):
            return {"value": [{"userPrincipalName": "a@lab.com"}, {"onPremisesSamAccountName": "b"}],
                    "@odata.nextLink": "https://graph/next"}
        if url == "https://graph/next":
            return {"value": [{"userPrincipalName": "c@lab.com"}]}
        return {}
    _stub(monkeypatch, responder)

    assert gc.list_group_members(CFG, "Domain Admins") == ["a@lab.com", "b", "c@lab.com"]


def test_list_group_members_missing_group_raises(monkeypatch):
    _stub(monkeypatch, lambda url, params: {"value": []})
    with pytest.raises(RuntimeError):
        gc.list_group_members(CFG, "Nope")


def test_enrich_returns_the_ad_user_shape(monkeypatch):
    def responder(url, params):
        if url.startswith("/users/"):
            return {"id": "u1", "userPrincipalName": "jdoe@lab.com", "displayName": "J", "accountEnabled": True}
        if "transitiveMemberOf" in url:
            return {"value": []}
        return {}
    _stub(monkeypatch, responder)

    plug = EntraEnricherPlugin(CFG)
    out = asyncio.run(plug.enrich({"user": "jdoe@lab.com"}))
    assert "ad_user" in out and out["ad_user"]["upn"] == "jdoe@lab.com"
    # No user on the incident -> a successful lookup that found nothing.
    assert asyncio.run(plug.enrich({"user": ""})) == {"ad_user": None}


def test_test_connection_reports_success_and_the_failure_reason(monkeypatch):
    _stub(monkeypatch, lambda url, params: {"value": [{"displayName": "Zebra Security"}]})
    plug = EntraEnricherPlugin(entra_config_from_env())
    ok = asyncio.run(plug.test_connection({"tenant_id": "t", "client_id": "c", "client_secret": "s"}))
    assert ok["success"] is True and "Zebra Security" in ok["detail"]

    def boom(cfg):
        raise RuntimeError("consent missing")
    monkeypatch.setattr(gc, "_token", boom)
    bad = asyncio.run(plug.test_connection({"tenant_id": "t", "client_id": "c", "client_secret": "s"}))
    assert bad["success"] is False and "consent missing" in bad["detail"]


# --------------------------------------------------------------------------- #
# Action: disable_user / reset_password via Graph
# --------------------------------------------------------------------------- #
def test_action_dry_run_only_simulates(monkeypatch):
    # No token/HTTP at all under dry_run.
    monkeypatch.setattr(gc, "_token", lambda cfg: (_ for _ in ()).throw(AssertionError("no HTTP under dry_run")))
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "disable_user", "params": {"sam_account_name": "jdoe"}}, dry_run=True))
    assert out["status"] == "simulated"


def test_disable_user_patches_account_enabled_false(monkeypatch):
    monkeypatch.setattr(gc, "_token", lambda cfg: "tok")
    monkeypatch.setattr(gc, "_graph_get", lambda cfg, token, url, params=None: _resolves_jdoe(url, params))
    seen = {}
    def patch(cfg, token, path, body):
        seen["path"], seen["body"] = path, body
        return 204
    monkeypatch.setattr(gc, "_graph_patch", patch)
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "disable_user", "params": {"sam_account_name": "jdoe"}}))
    assert out["status"] == "executed" and out["ok"] is True and out["target_upn"] == "jdoe@lab.com"
    assert seen["path"] == "/users/u1" and seen["body"] == {"accountEnabled": False}


def test_disable_user_reports_a_graph_rejection(monkeypatch):
    monkeypatch.setattr(gc, "_token", lambda cfg: "tok")
    monkeypatch.setattr(gc, "_graph_get", lambda cfg, token, url, params=None: _resolves_jdoe(url, params))
    monkeypatch.setattr(gc, "_graph_patch", lambda cfg, token, path, body: 403)
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "disable_user", "params": {"sam_account_name": "jdoe"}}))
    assert out["status"] == "failed" and out["ok"] is False and "403" in out["message"]


def test_reset_password_revokes_sessions(monkeypatch):
    monkeypatch.setattr(gc, "_token", lambda cfg: "tok")
    monkeypatch.setattr(gc, "_graph_get", lambda cfg, token, url, params=None: _resolves_jdoe(url, params))
    seen = {}
    def post(cfg, token, path):
        seen["path"] = path
        return 204
    monkeypatch.setattr(gc, "_graph_post", post)
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "reset_password", "params": {"sam_account_name": "jdoe"}}))
    assert out["status"] == "executed" and out["ok"] is True
    assert seen["path"] == "/users/u1/revokeSignInSessions"


def test_action_on_unknown_user_fails_cleanly(monkeypatch):
    monkeypatch.setattr(gc, "_token", lambda cfg: "tok")
    monkeypatch.setattr(gc, "_graph_get", lambda cfg, token, url, params=None: {"value": []})
    # If resolution fails, no write is attempted.
    monkeypatch.setattr(gc, "_graph_patch", lambda *a, **k: (_ for _ in ()).throw(AssertionError("must not write")))
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "disable_user", "params": {"sam_account_name": "ghost"}}))
    assert out["status"] == "failed" and out["ok"] is False and "no encontrado" in out["message"]


def test_action_missing_identity_is_refused_before_graph(monkeypatch):
    monkeypatch.setattr(gc, "_token", lambda cfg: (_ for _ in ()).throw(AssertionError("no HTTP")))
    plug = EntraActionPlugin(CFG)
    out = asyncio.run(plug.execute({"action_type": "disable_user", "params": {}}))
    assert out["status"] == "failed" and "sam_account_name" in out["message"]


def test_action_rejects_unsupported_type(monkeypatch):
    plug = EntraActionPlugin(CFG)
    with pytest.raises(ValueError):
        asyncio.run(plug.execute({"action_type": "block_ip", "params": {"ip": "1.2.3.4"}}))
