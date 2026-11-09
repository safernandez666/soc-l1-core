"""Named entity lists, their membership matching, and the risk-score
adjustments the triage scorer applies from them."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

import pytest

from agents.guardrails import rule_matches
from agents.triage_scorer import RiskScorer
from api.plugin_state import LISTS_KEY, RISK_ADJUSTMENTS_KEY
from core import entity_lists as el
from core.models import Alert
from core.risk_adjustments import apply_adjustments, normalize_adjustment


# --------------------------------------------------------------------------- #
# Membership matching
# --------------------------------------------------------------------------- #
def test_account_list_matches_normalised_logins():
    lst = {"kind": "accounts", "entries": ["Administrator", "jdoe@lab.local"]}
    for login in ("administrator", "LAB\\Administrator", "ADMINISTRATOR$", "jdoe", "jdoe@other.com"):
        assert el.list_contains(lst, login), login
    assert not el.list_contains(lst, "intruso")
    assert not el.list_contains(lst, "")


def test_ip_list_matches_exact_and_cidr():
    lst = {"kind": "ips", "entries": ["203.0.113.7", "10.20.0.0/16"]}
    assert el.list_contains(lst, "203.0.113.7")
    assert el.list_contains(lst, "10.20.5.9")        # inside the CIDR
    assert not el.list_contains(lst, "10.21.0.1")
    assert not el.list_contains(lst, "nope")


def test_lists_matching_returns_display_names():
    lists = {
        "admins": {"id": "admins", "name": "Admins", "kind": "accounts", "entries": ["jdoe"]},
        "vpn": {"id": "vpn", "name": "Rango VPN", "kind": "ips", "entries": ["10.8.0.0/24"]},
    }
    assert el.lists_matching(lists, ["admins", "vpn"], "jdoe") == ["Admins"]
    assert el.value_in_any(lists, ["vpn"], "10.8.0.5") is True
    assert el.value_in_any(lists, ["admins"], "10.8.0.5") is False


def test_normalize_list_validates_and_slugs():
    lst = el.normalize_list({"name": "Admins Protegidos", "kind": "accounts", "entries": ["a", "a", " b "]})
    assert lst["id"] == "admins-protegidos" and lst["entries"] == ["a", "b"]
    with pytest.raises(ValueError):
        el.normalize_list({"name": "x", "kind": "ips", "entries": ["not-an-ip"]})
    with pytest.raises(ValueError):
        el.normalize_list({"name": "", "kind": "accounts"})
    with pytest.raises(ValueError):
        el.normalize_list({"name": "d", "source": "dynamic"})  # missing plugin/group


# --------------------------------------------------------------------------- #
# Risk adjustments (pure)
# --------------------------------------------------------------------------- #
def test_adjustment_lowers_score_for_expected_admin_context():
    lists = {"admins": {"id": "admins", "name": "Admins", "kind": "accounts", "entries": ["jdoe"]}}
    rule = {"id": "r1", "enabled": True, "adjust": -15, "categories": ["vpn"], "off_hours": True,
            "actor_in_lists": ["admins"], "reason": "VPN admin esperada"}
    delta, terms = apply_adjustments(category="vpn", is_off_hours=True, actor="jdoe", source_ip=None,
                                     adjustments=[rule], lists_by_id=lists)
    assert delta == -15 and "VPN admin esperada" in terms[0] and "Admins" in terms[0]
    # Wrong category / in-hours / unknown actor -> no change.
    assert apply_adjustments(category="malware", is_off_hours=True, actor="jdoe", source_ip=None, adjustments=[rule], lists_by_id=lists)[0] == 0
    assert apply_adjustments(category="vpn", is_off_hours=False, actor="jdoe", source_ip=None, adjustments=[rule], lists_by_id=lists)[0] == 0
    assert apply_adjustments(category="vpn", is_off_hours=True, actor="otro", source_ip=None, adjustments=[rule], lists_by_id=lists)[0] == 0


def test_adjustment_raises_score_for_known_bad_ip():
    lists = {"bad": {"id": "bad", "name": "IPs atacantes", "kind": "ips", "entries": ["203.0.113.0/24"]}}
    rule = {"id": "r2", "enabled": True, "adjust": 20, "source_ip_in_lists": ["bad"], "reason": "IP reportada"}
    delta, terms = apply_adjustments(category="brute_force", is_off_hours=False, actor=None, source_ip="203.0.113.9",
                                     adjustments=[rule], lists_by_id=lists)
    assert delta == 20 and terms[0].startswith("+20")


def test_normalize_adjustment_rejects_conditionless_or_zero():
    with pytest.raises(ValueError):
        normalize_adjustment({"name": "x", "adjust": 0, "categories": ["vpn"]})
    with pytest.raises(ValueError):
        normalize_adjustment({"name": "x", "adjust": -5})  # no condition
    ok = normalize_adjustment({"name": "x", "adjust": -5, "actor_in_lists": ["admins"]})
    assert ok["adjust"] == -5 and ok["enabled"] is True and ok["id"]


# --------------------------------------------------------------------------- #
# Scorer integration
# --------------------------------------------------------------------------- #
def _alert(**kw) -> Alert:
    base = dict(id="A1", rule_id="5710", rule_level=10, rule_description="x", agent_id="1",
                agent_name="dc", full_log="l", timestamp=datetime(2026, 11, 8, 3, 0, tzinfo=timezone.utc))
    base.update(kw)
    return Alert(**base)


def test_scorer_applies_adjustment_and_clamps_at_zero():
    scorer = RiskScorer()
    lists = {"admins": {"id": "admins", "name": "Admins", "kind": "accounts", "entries": ["jdoe"]}}
    rule = {"id": "r", "enabled": True, "adjust": -90, "actor_in_lists": ["admins"], "reason": "esperado"}
    # level 10 -> base 66, off-hours +10 = 76; -90 clamps to 0.
    score, basis = scorer.score_breakdown(_alert(user="jdoe"), category="vpn", adjustments=[rule], lists_by_id=lists)
    assert score == 0 and any("esperado" in t for t in basis)
    # Without the actor, no adjustment.
    score2, _ = scorer.score_breakdown(_alert(user="otro"), category="vpn", adjustments=[rule], lists_by_id=lists)
    assert score2 == 76


# --------------------------------------------------------------------------- #
# Guardrail protection filters (account_lists / ip_lists)
# --------------------------------------------------------------------------- #
_PROT_LISTS = {
    "admins": {"id": "admins", "name": "Admins", "kind": "accounts", "entries": ["Administrator", "svc_backup"]},
    "crown": {"id": "crown", "name": "Joyas", "kind": "ips", "entries": ["10.0.0.0/8", "203.0.113.5"]},
}


def test_account_list_filter_protects_only_listed_accounts():
    rule = {"enabled": True, "effect": "block", "action_types": ["disable_user"], "account_lists": ["admins"]}
    # A member of the protected list -> the rule matches (the action is vetoed).
    assert rule_matches(rule, action_type="disable_user", sam_account_name="LAB\\administrator", lists_by_id=_PROT_LISTS)
    # A non-member, or an action with no account at all -> no match.
    assert not rule_matches(rule, action_type="disable_user", sam_account_name="intruso", lists_by_id=_PROT_LISTS)
    assert not rule_matches(rule, action_type="disable_user", sam_account_name=None, lists_by_id=_PROT_LISTS)
    # A referenced list that no longer exists never matches (not fail-open).
    assert not rule_matches(rule, action_type="disable_user", sam_account_name="administrator", lists_by_id={})


def test_ip_list_filter_protects_exact_and_cidr():
    rule = {"enabled": True, "effect": "block", "action_types": ["block_ip"], "ip_lists": ["crown"]}
    assert rule_matches(rule, action_type="block_ip", ip_target="10.20.30.40", lists_by_id=_PROT_LISTS)  # inside /8
    assert rule_matches(rule, action_type="block_ip", ip_target="203.0.113.5", lists_by_id=_PROT_LISTS)  # exact
    assert not rule_matches(rule, action_type="block_ip", ip_target="8.8.8.8", lists_by_id=_PROT_LISTS)
    assert not rule_matches(rule, action_type="block_ip", ip_target=None, lists_by_id=_PROT_LISTS)


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_lists_and_adjustments_crud(api_test_client, fake_config_service):
    # Create a static account list.
    r = api_test_client.post("/lists", json={"name": "Admins", "kind": "accounts", "entries": ["jdoe", "admin"]})
    assert r.status_code == 200 and r.json()["id"] == "admins" and r.json()["entries"] == ["jdoe", "admin"]
    assert {l["id"] for l in api_test_client.get("/lists").json()} == {"admins"}
    # A bad IP entry is refused.
    assert api_test_client.post("/lists", json={"name": "Bad", "kind": "ips", "entries": ["nope"]}).status_code == 400
    # Create an adjustment referencing the list.
    adj = api_test_client.post("/risk-adjustments", json={"name": "VPN admin", "adjust": -15, "categories": ["vpn"], "actor_in_lists": ["admins"]})
    assert adj.status_code == 200 and adj.json()["adjust"] == -15
    assert len(api_test_client.get("/risk-adjustments").json()) == 1
    # They are stored under the reserved keys, never leaking via /config.
    cfg = api_test_client.get("/config").json()
    assert LISTS_KEY not in cfg and RISK_ADJUSTMENTS_KEY not in cfg
    # Delete.
    assert api_test_client.delete("/lists/admins").json()["deleted"] is True
    assert api_test_client.get("/lists").json() == []


def test_sync_requires_dynamic_and_reports_missing_plugin(api_test_client, fake_config_service):
    api_test_client.post("/lists", json={"name": "Est", "kind": "accounts", "entries": ["a"]})
    assert api_test_client.post("/lists/est/sync").status_code == 400  # static can't sync
    # A dynamic list pointing at a plugin with no list_members records an honest error.
    made = api_test_client.post("/lists", json={
        "name": "Din", "kind": "accounts", "source": "dynamic",
        "dynamic": {"plugin": "notify", "group": "Admins"},
    }).json()
    assert made["sync_error"] and "notify" in made["sync_error"]
