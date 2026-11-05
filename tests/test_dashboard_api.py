"""Tests for the KPI dashboard API (``api/dashboard.py``) and the new ``/``
landing redirect + ``/static/dashboard.html`` smoke test in ``api/main.py``.

Fixture style follows ``tests/test_marketplace_api.py`` /
``tests/test_mitre_coverage_api.py`` / ``tests/test_api_main.py``: the shared
``api_test_client``/``fake_cache``/``enable_plugin`` fixtures from
``tests/conftest.py``, incidents seeded directly into ``fake_cache`` the same
way ``tests/test_api_main.py`` seeds ``incident:INC-1`` for the approve/
reject tests.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _seed(fake_cache, incident: dict) -> None:
    asyncio.run(fake_cache.set_json(f"incident:{incident['id']}", incident))


# ---------------------------------------------------------------------------
# Empty state
# ---------------------------------------------------------------------------


def test_empty_state_returns_sensible_zeros_not_an_error(api_test_client):
    resp = api_test_client.get("/dashboard/kpis")
    assert resp.status_code == 200
    body = resp.json()
    assert body["alerts_today"] == 0
    assert body["incidents_open"] == 0
    assert body["pending_approval"] == 0
    assert body["actions_today"] == {"total": 0, "automated": 0, "approved": 0}
    assert body["open_by_priority"] == {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
    }
    assert body["mitre_coverage"] == {"covered_count": 0, "total": body["mitre_coverage"]["total"]}
    assert body["mitre_coverage"]["total"] > 0
    assert body["connectors_active"] == 0
    assert "generated_at" in body


# ---------------------------------------------------------------------------
# Realistic fixture covering all 7 KPIs
# ---------------------------------------------------------------------------


def test_kpis_with_a_realistic_fixture(api_test_client, fake_cache, enable_plugin):
    now = datetime.now(UTC)

    # 1. Alertas hoy: one created now (counts), one >24h ago (must NOT count).
    _seed(
        fake_cache,
        {
            "id": "INC-TODAY",
            "created_at": _iso(now - timedelta(hours=1)),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-OLD",
            "created_at": _iso(now - timedelta(hours=30)),
            "status": "open",
            "priority": "medium",
            "actions_executed": [],
        },
    )

    # 3. Pendientes de tu aprobación: open incident with a pending_approval action.
    _seed(
        fake_cache,
        {
            "id": "INC-PENDING",
            "created_at": _iso(now - timedelta(hours=2)),
            "status": "open",
            "priority": "critical",
            "actions_executed": [
                {"action": {"action_type": "block_ip", "automated": False}, "status": "pending_approval"},
                {"action": {"action_type": "notify", "automated": False}, "status": "pending_approval"},
            ],
        },
    )

    # 2. Incidentes abiertos: a closed one must NOT count as open.
    _seed(
        fake_cache,
        {
            "id": "INC-CLOSED",
            "created_at": _iso(now - timedelta(hours=3)),
            "status": "closed",
            "priority": "low",
            "actions_executed": [],
        },
    )

    # 4. Acciones ejecutadas hoy: one automated (ran, no human), one approved
    # by a human, both executed within the last 24h. Plus a stale one >24h
    # ago that must NOT count.
    _seed(
        fake_cache,
        {
            "id": "INC-ACTIONS",
            "created_at": _iso(now - timedelta(hours=4)),
            "status": "in_progress",
            "priority": "low",
            "actions_executed": [
                {
                    "action": {"action_type": "notify", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(minutes=30)),
                },
                {
                    "action": {"action_type": "block_ip", "automated": False},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(minutes=10)),
                    "approved_by": "operator",
                },
                {
                    "action": {"action_type": "disable_user", "automated": False},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(hours=48)),
                    "approved_by": "operator",
                },
            ],
        },
    )

    # 5. Por prioridad -- already covered by INC-TODAY(high)/INC-PENDING(critical)
    # /INC-ACTIONS(low) above among open incidents; add one more "medium" open.
    _seed(
        fake_cache,
        {
            "id": "INC-MEDIUM-OPEN",
            "created_at": _iso(now - timedelta(hours=5)),
            "status": "open",
            "priority": "medium",
            "actions_executed": [],
        },
    )

    # 7. Conectores activos: enable one plugin, leave the other disabled.
    enable_plugin("wazuh")

    resp = api_test_client.get("/dashboard/kpis")
    assert resp.status_code == 200
    body = resp.json()

    # "today" is by created_at alone, independent of status: every seeded
    # incident except INC-OLD (30h ago) was created within the last 24h --
    # INC-TODAY, INC-PENDING, INC-CLOSED, INC-ACTIONS, INC-MEDIUM-OPEN.
    assert body["alerts_today"] == 5

    # Open = everything except INC-CLOSED: TODAY, PENDING, ACTIONS, MEDIUM-OPEN
    # (INC-OLD is also "open" by status even though it's not "today").
    assert body["incidents_open"] == 5

    assert body["pending_approval"] == 1  # INC-PENDING only

    assert body["actions_today"]["automated"] == 1
    assert body["actions_today"]["approved"] == 1
    assert body["actions_today"]["total"] == 2

    assert body["open_by_priority"] == {
        "critical": 1,  # INC-PENDING
        "high": 1,  # INC-TODAY
        "medium": 2,  # INC-OLD, INC-MEDIUM-OPEN
        "low": 1,  # INC-ACTIONS
    }

    # wazuh declares T1110 in its manifest (see test_mitre_coverage_api.py).
    assert body["mitre_coverage"]["covered_count"] >= 1
    assert body["mitre_coverage"]["total"] > 0

    assert body["connectors_active"] == 1  # wazuh only; ad left disabled


# ---------------------------------------------------------------------------
# Regression: automated=True + approved_by set must not double-count
# ---------------------------------------------------------------------------


def test_automated_and_approved_action_counts_once_in_approved_bucket(api_test_client, fake_cache):
    """Several real response plans (narrator_planner.py) pair
    action.automated=True with approval_required=True -- e.g. brute force's
    DISABLE_USER, data exfiltration's BLOCK_IP, and every quarantine_file
    action. narrator_agent.py's _initial_status starts those as
    "pending_approval" regardless of the automated flag, so a human DID
    approve it (approved_by gets set by api/main.py's approve_action) even
    though the nested action is also marked automated=True.

    Before this fix, api/dashboard.py counted such an entry in BOTH the
    "automated" and "approved" buckets, inflating actions_today.total above
    the real number of distinct executed actions. approved_by must win:
    the entry counts exactly once, in "approved".
    """
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-BOTH-FLAGS",
            "created_at": _iso(now - timedelta(hours=1)),
            "status": "open",
            "priority": "high",
            "actions_executed": [
                {
                    # automated=True on the nested action, but it still went
                    # through human approval (approved_by set) -- mirrors
                    # narrator_planner.py's DISABLE_USER/BLOCK_IP/quarantine
                    # actions exactly.
                    "action": {"action_type": "disable_user", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(minutes=5)),
                    "approved_by": "operator",
                },
            ],
        },
    )

    resp = api_test_client.get("/dashboard/kpis")
    assert resp.status_code == 200
    body = resp.json()

    assert body["actions_today"]["approved"] == 1
    assert body["actions_today"]["automated"] == 0
    assert body["actions_today"]["total"] == 1  # not 2 -- counted exactly once


# ---------------------------------------------------------------------------
# GET / redirect
# ---------------------------------------------------------------------------


def test_root_redirects_to_dashboard(api_test_client):
    resp = api_test_client.get("/", follow_redirects=False)
    assert resp.status_code in (301, 302, 307, 308)
    assert resp.headers["location"] == "/static/dashboard.html"


def test_root_redirect_followed_lands_on_dashboard(api_test_client):
    resp = api_test_client.get("/")
    assert resp.status_code == 200
    assert str(resp.url).endswith("/static/dashboard.html")


# ---------------------------------------------------------------------------
# Static page smoke test (mirrors tests/test_static_pages_served.py)
# ---------------------------------------------------------------------------


def test_dashboard_page_served(api_test_client):
    resp = api_test_client.get("/static/dashboard.html")
    assert resp.status_code == 200
    assert "/dashboard/kpis" in resp.text
