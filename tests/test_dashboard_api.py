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

from fastapi.testclient import TestClient


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _seed(fake_cache, incident: dict) -> None:
    asyncio.run(fake_cache.set_json(f"incident:{incident['id']}", incident))


def _seed_alert(fake_cache, alert: dict) -> None:
    asyncio.run(fake_cache.set_json(f"alert:{alert['id']}", alert))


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


# ---------------------------------------------------------------------------
# Period-aware KPIs + trends (dashboard redesign)
# ---------------------------------------------------------------------------


def test_default_period_is_day_and_matches_the_original_24h_window(api_test_client, fake_cache):
    """No ``?period=`` at all must reproduce the exact pre-existing shape
    (plus the new additive ``period``/``period_days``/``trends`` keys) --
    the backward-compatibility contract for existing callers."""
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-RECENT",
            "created_at": _iso(now - timedelta(hours=1)),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/kpis")
    assert resp.status_code == 200
    body = resp.json()
    assert body["period"] == "day"
    assert body["period_days"] == 1
    assert body["alerts_today"] == 1
    assert "trends" in body
    assert set(body["trends"].keys()) == {"alerts_today", "actions_today"}


def test_unknown_period_value_falls_back_to_day_instead_of_erroring(api_test_client):
    resp = api_test_client.get("/dashboard/kpis?period=fortnight")
    assert resp.status_code == 200
    assert resp.json()["period"] == "day"


def test_period_week_widens_the_alerts_window_to_7_days(api_test_client, fake_cache):
    now = datetime.now(UTC)
    # Inside the last 24h AND the last 7d.
    _seed(
        fake_cache,
        {
            "id": "INC-TODAY",
            "created_at": _iso(now - timedelta(hours=2)),
            "status": "open",
            "priority": "low",
            "actions_executed": [],
        },
    )
    # 3 days ago: outside period=day's window, inside period=week's.
    _seed(
        fake_cache,
        {
            "id": "INC-3D",
            "created_at": _iso(now - timedelta(days=3)),
            "status": "open",
            "priority": "low",
            "actions_executed": [],
        },
    )

    day_resp = api_test_client.get("/dashboard/kpis?period=day").json()
    week_resp = api_test_client.get("/dashboard/kpis?period=week").json()

    assert day_resp["alerts_today"] == 1
    assert week_resp["period"] == "week"
    assert week_resp["period_days"] == 7
    assert week_resp["alerts_today"] == 2


def test_trend_compares_current_period_to_the_immediately_preceding_one(api_test_client, fake_cache):
    now = datetime.now(UTC)
    # Current day window (last 24h): 2 alerts.
    for i in range(2):
        _seed(
            fake_cache,
            {
                "id": f"INC-NOW-{i}",
                "created_at": _iso(now - timedelta(hours=1)),
                "status": "open",
                "priority": "low",
                "actions_executed": [],
            },
        )
    # Previous day window (24h-48h ago): 1 alert.
    _seed(
        fake_cache,
        {
            "id": "INC-PREV",
            "created_at": _iso(now - timedelta(hours=30)),
            "status": "open",
            "priority": "low",
            "actions_executed": [],
        },
    )

    body = api_test_client.get("/dashboard/kpis?period=day").json()
    assert body["alerts_today"] == 2
    assert body["trends"]["alerts_today"]["previous"] == 1
    assert body["trends"]["alerts_today"]["delta_pct"] == 100.0


def test_trend_delta_from_zero_previous_is_null_unless_current_is_also_zero(api_test_client, fake_cache):
    # No incidents at all: current=0, previous=0 -> a real, well-defined 0%.
    body = api_test_client.get("/dashboard/kpis?period=day").json()
    assert body["trends"]["alerts_today"] == {"previous": 0, "delta_pct": 0.0}

    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-NEW",
            "created_at": _iso(now - timedelta(hours=1)),
            "status": "open",
            "priority": "low",
            "actions_executed": [],
        },
    )
    # current=1, previous=0 -> undefined ("nuevo"), not a fabricated %.
    body = api_test_client.get("/dashboard/kpis?period=day").json()
    assert body["trends"]["alerts_today"] == {"previous": 0, "delta_pct": None}


def test_snapshot_kpis_are_unaffected_by_period_and_carry_no_trend(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-OLD-OPEN",
            "created_at": _iso(now - timedelta(days=20)),
            "status": "open",
            "priority": "critical",
            "actions_executed": [],
        },
    )
    day_body = api_test_client.get("/dashboard/kpis?period=day").json()
    month_body = api_test_client.get("/dashboard/kpis?period=month").json()

    # incidents_open is a live snapshot: present in both regardless of
    # period, same value either way.
    assert day_body["incidents_open"] == month_body["incidents_open"] == 1
    assert day_body["open_by_priority"] == month_body["open_by_priority"]
    assert "incidents_open" not in day_body["trends"]
    assert "open_by_priority" not in day_body["trends"]


# ---------------------------------------------------------------------------
# GET /dashboard/timeseries (audit_events sparklines)
# ---------------------------------------------------------------------------


def test_timeseries_empty_audit_table_returns_zero_filled_series_not_an_error(api_test_client):
    resp = api_test_client.get("/dashboard/timeseries?days=5")
    assert resp.status_code == 200
    body = resp.json()
    assert body["days"] == 5
    assert len(body["alerts"]["series"]) == 5
    assert all(point["count"] == 0 for point in body["alerts"]["series"])
    assert body["alerts"]["total"] == 0
    assert len(body["actions_executed"]["series"]) == 5
    assert body["actions_executed"]["total"] == 0


def test_timeseries_buckets_audit_rows_by_day_and_event_type(api_test_client, fake_audit_pool):
    # Anchored at midday so "an hour ago" is still today whatever the clock
    # says: run at 00:30 UTC, the rows below fell on yesterday and the
    # today bucket read 0.
    now = datetime.now(UTC).replace(hour=12, minute=0, second=0, microsecond=0)
    fake_audit_pool.rows = [
        {
            "timestamp": now - timedelta(hours=1),
            "event_type": "incident_created",
            "agent": "triage_agent",
            "incident_id": "INC-1",
        },
        {
            "timestamp": now - timedelta(hours=2),
            "event_type": "incident_created",
            "agent": "triage_agent",
            "incident_id": "INC-2",
        },
        {
            "timestamp": now - timedelta(days=1, hours=1),
            "event_type": "executor_action_dispatched",
            "agent": "executor_agent",
            "incident_id": "INC-3",
        },
        # Outside the 3-day window entirely -- must not be counted even
        # though the fake pool returns it unconditionally (the real
        # filtering happens in Python -- see api/dashboard.py).
        {
            "timestamp": now - timedelta(days=10),
            "event_type": "incident_created",
            "agent": "triage_agent",
            "incident_id": "INC-OLD",
        },
        # A different event_type entirely -- must not be counted in either
        # series.
        {
            "timestamp": now - timedelta(hours=1),
            "event_type": "narrator_fallback_heuristic",
            "agent": "narrator_agent",
            "incident_id": "INC-4",
        },
    ]

    resp = api_test_client.get("/dashboard/timeseries?days=3")
    assert resp.status_code == 200
    body = resp.json()

    assert body["alerts"]["total"] == 2
    assert body["actions_executed"]["total"] == 1
    today_key = now.date().isoformat()
    yesterday_key = (now - timedelta(days=1)).date().isoformat()
    alerts_by_date = {p["date"]: p["count"] for p in body["alerts"]["series"]}
    actions_by_date = {p["date"]: p["count"] for p in body["actions_executed"]["series"]}
    assert alerts_by_date[today_key] == 2
    assert actions_by_date[yesterday_key] == 1


def test_timeseries_days_param_is_clamped_to_a_sane_range(api_test_client):
    resp = api_test_client.get("/dashboard/timeseries?days=9999")
    assert resp.status_code == 200
    assert resp.json()["days"] == 90  # _MAX_TIMESERIES_DAYS

    resp = api_test_client.get("/dashboard/timeseries?days=0")
    assert resp.status_code == 200
    assert resp.json()["days"] == 1


def test_timeseries_with_no_audit_pool_and_no_dsn_degrades_gracefully(api_app, auth_headers):
    """Mirrors a real deployment with no Postgres DSN configured at all --
    must return zero-filled data, never 500."""
    api_app.state.audit_pool = None
    api_app.state.postgres_dsn = None
    client = TestClient(api_app, headers=auth_headers)
    resp = client.get("/dashboard/timeseries?days=2")
    assert resp.status_code == 200
    body = resp.json()
    assert body["alerts"]["total"] == 0
    assert body["actions_executed"]["total"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/recent-activity (audit_events feed)
# ---------------------------------------------------------------------------


def test_recent_activity_empty_table_returns_empty_list(api_test_client):
    resp = api_test_client.get("/dashboard/recent-activity")
    assert resp.status_code == 200
    assert resp.json() == {"events": []}


def test_recent_activity_sorts_newest_first_and_respects_limit(api_test_client, fake_audit_pool):
    now = datetime.now(UTC)
    fake_audit_pool.rows = [
        {
            "timestamp": now - timedelta(minutes=30),
            "event_type": "incident_created",
            "agent": "triage_agent",
            "incident_id": "INC-OLDER",
        },
        {
            "timestamp": now - timedelta(minutes=5),
            "event_type": "executor_action_dispatched",
            "agent": "executor_agent",
            "incident_id": "INC-NEWEST",
        },
        {
            "timestamp": now - timedelta(minutes=15),
            "event_type": "incident_created",
            "agent": "triage_agent",
            "incident_id": "INC-MIDDLE",
        },
    ]

    resp = api_test_client.get("/dashboard/recent-activity?limit=2")
    assert resp.status_code == 200
    events = resp.json()["events"]
    assert len(events) == 2
    assert events[0]["incident_id"] == "INC-NEWEST"
    assert events[1]["incident_id"] == "INC-MIDDLE"
    assert events[0]["agent"] == "executor_agent"
    assert events[0]["event_type"] == "executor_action_dispatched"


# ---------------------------------------------------------------------------
# GET /dashboard/actions-breakdown (incidents-sourced, 3 tabs)
# ---------------------------------------------------------------------------


def test_actions_breakdown_classifies_automatic_approved_and_rejected(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-MIX",
            "created_at": _iso(now - timedelta(days=1)),
            "updated_at": _iso(now - timedelta(days=2)),
            "status": "in_progress",
            "priority": "medium",
            "actions_executed": [
                {
                    "action": {"action_type": "notify", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now),
                },
                {
                    "action": {"action_type": "block_ip", "automated": False},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(days=1)),
                    "approved_by": "operator",
                },
                {
                    # No executed_at at all (real shape for a rejected
                    # entry) -- must fall back to the incident's updated_at.
                    "action": {"action_type": "disable_user", "automated": False},
                    "status": "rejected",
                },
            ],
        },
    )

    resp = api_test_client.get("/dashboard/actions-breakdown?days=7")
    assert resp.status_code == 200
    body = resp.json()

    today_key = now.date().isoformat()
    yesterday_key = (now - timedelta(days=1)).date().isoformat()
    two_days_ago_key = (now - timedelta(days=2)).date().isoformat()

    automatic_by_date = {p["date"]: p["count"] for p in body["automatic"]}
    approved_by_date = {p["date"]: p["count"] for p in body["approved"]}
    rejected_by_date = {p["date"]: p["count"] for p in body["rejected"]}

    assert automatic_by_date[today_key] == 1
    assert approved_by_date[yesterday_key] == 1
    assert rejected_by_date[two_days_ago_key] == 1  # bucketed by updated_at


def test_actions_breakdown_outside_window_is_excluded(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-STALE",
            "created_at": _iso(now - timedelta(days=30)),
            "status": "closed",
            "priority": "low",
            "actions_executed": [
                {
                    "action": {"action_type": "notify", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now - timedelta(days=30)),
                },
            ],
        },
    )
    resp = api_test_client.get("/dashboard/actions-breakdown?days=7")
    body = resp.json()
    assert sum(p["count"] for p in body["automatic"]) == 0


# ---------------------------------------------------------------------------
# GET /dashboard/incidents-by-priority (Redis incidents, stacked chart)
# ---------------------------------------------------------------------------


def test_incidents_by_priority_groups_by_day_and_priority(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-CRIT-TODAY",
            "created_at": _iso(now),
            "status": "open",
            "priority": "critical",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-HIGH-TODAY",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-LOW-YESTERDAY",
            "created_at": _iso(now - timedelta(days=1)),
            "status": "closed",
            "priority": "low",
            "actions_executed": [],
        },
    )

    resp = api_test_client.get("/dashboard/incidents-by-priority?days=3")
    assert resp.status_code == 200
    body = resp.json()
    assert body["days"] == 3
    assert len(body["dates"]) == 3
    today_idx = body["dates"].index(now.date().isoformat())
    yesterday_idx = body["dates"].index((now - timedelta(days=1)).date().isoformat())

    assert body["by_priority"]["critical"][today_idx] == 1
    assert body["by_priority"]["high"][today_idx] == 1
    assert body["by_priority"]["low"][yesterday_idx] == 1
    assert body["by_priority"]["medium"][today_idx] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/new-assets (addendum: "Nuevos activos/identidades vistas")
# ---------------------------------------------------------------------------


def test_new_assets_counts_each_identity_once_on_its_earliest_day(api_test_client, fake_cache):
    now = datetime.now(UTC)
    # Same source_ip appears in two incidents, 2 days apart -- must count
    # ONCE, on the EARLIER day (not every time it reappears).
    _seed(
        fake_cache,
        {
            "id": "INC-FIRST-SIGHTING",
            "created_at": _iso(now - timedelta(days=2)),
            "status": "open",
            "priority": "high",
            "source_ip": "10.0.0.5",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-REAPPEARANCE",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "source_ip": "10.0.0.5",
            "actions_executed": [],
        },
    )
    # A brand-new account, first (and only) seen today.
    _seed(
        fake_cache,
        {
            "id": "INC-NEW-USER",
            "created_at": _iso(now),
            "status": "open",
            "priority": "medium",
            "user": "jdoe",
            "actions_executed": [],
        },
    )

    resp = api_test_client.get("/dashboard/new-assets?days=5")
    assert resp.status_code == 200
    body = resp.json()

    two_days_ago_key = (now - timedelta(days=2)).date().isoformat()
    today_key = now.date().isoformat()
    by_date = {p["date"]: p["count"] for p in body["new_assets"]["series"]}

    assert by_date[two_days_ago_key] == 1  # 10.0.0.5's one and only "new" count
    assert by_date[today_key] == 1  # jdoe only -- 10.0.0.5 does NOT count again
    assert body["new_assets"]["total"] == 2


def test_new_assets_ignores_unknown_and_empty_placeholder_values(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-NO-AGENT-BLOCK",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            # Mirrors plugins/wazuh/connector.py's literal "unknown"
            # fallback when the source alert has no agent block.
            "agent_id": "unknown",
            "source_ip": None,
            "destination_ip": "",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/new-assets?days=5")
    assert resp.status_code == 200
    assert resp.json()["new_assets"]["total"] == 0


def test_new_assets_different_fields_with_the_same_value_are_distinct(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-COLLISION",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            "source_ip": "shared-value",
            "user": "shared-value",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/new-assets?days=5")
    assert resp.status_code == 200
    # (source_ip, "shared-value") and (user, "shared-value") are 2 distinct
    # identities, not 1 -- a string collision across different fields must
    # not dedupe them together.
    assert resp.json()["new_assets"]["total"] == 2


def test_new_assets_uses_full_incident_history_not_just_the_chart_window(api_test_client, fake_cache):
    """An identity first seen 20 days ago (outside a 5-day chart window)
    that reappears today must NOT be counted as "new" today -- the
    dedup scope is every incident Redis currently has, not just the
    chart's own window."""
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-OLD-SIGHTING",
            "created_at": _iso(now - timedelta(days=20)),
            "status": "closed",
            "priority": "low",
            "source_ip": "10.0.0.9",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-REAPPEARS-TODAY",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            "source_ip": "10.0.0.9",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/new-assets?days=5")
    assert resp.status_code == 200
    # Its true first appearance (20 days ago) is outside the 5-day window,
    # so nothing shows up in today's bucket for it.
    assert resp.json()["new_assets"]["total"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/automation-rate (addendum: "Tasa de automatización")
# ---------------------------------------------------------------------------


def test_automation_rate_computes_percentage_and_current_value(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-RATE",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            "actions_executed": [
                {
                    "action": {"action_type": "notify", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now),
                },
                {
                    "action": {"action_type": "notify", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now),
                },
                {
                    "action": {"action_type": "block_ip", "automated": False},
                    "status": "success",
                    "executed_at": _iso(now),
                    "approved_by": "operator",
                },
            ],
        },
    )
    resp = api_test_client.get("/dashboard/automation-rate?days=5")
    assert resp.status_code == 200
    body = resp.json()
    # 2 automated out of 3 executed (2 automated + 1 approved) = 66.7%.
    assert body["current_rate_pct"] == 66.7
    today = body["series"][-1]
    assert today["automated"] == 2
    assert today["approved"] == 1
    assert today["rate_pct"] == 66.7


def test_automation_rate_is_null_not_zero_on_a_day_with_no_executed_actions(api_test_client):
    resp = api_test_client.get("/dashboard/automation-rate?days=5")
    assert resp.status_code == 200
    body = resp.json()
    assert body["current_rate_pct"] is None
    assert all(point["rate_pct"] is None for point in body["series"])


# ---------------------------------------------------------------------------
# GET /dashboard/incidents-by-category (the one extra, left-to-judgment widget)
# ---------------------------------------------------------------------------


def test_incidents_by_category_zero_fills_known_categories(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-MALWARE",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "category": "malware",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-by-category?days=30")
    assert resp.status_code == 200
    body = resp.json()
    assert body["by_category"]["malware"] == 1
    assert body["by_category"]["intrusion"] == 0  # present, zero-filled
    assert set(body["by_category"].keys()) >= {
        "malware", "intrusion", "policy_violation", "anomaly",
        "unauthorized_access", "data_exfiltration", "brute_force", "suspicious_activity",
    }


def test_incidents_by_category_respects_the_window(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-OLD-MALWARE",
            "created_at": _iso(now - timedelta(days=40)),
            "status": "closed",
            "priority": "high",
            "category": "malware",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-by-category?days=7")
    assert resp.status_code == 200
    assert resp.json()["by_category"]["malware"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/attacks-by-country (Redis incidents' source_geo.country)
# ---------------------------------------------------------------------------


def test_attacks_by_country_with_no_source_geo_data_returns_an_empty_list_not_an_error(
    api_test_client, fake_cache
):
    """As of this change nothing writes Incident.source_geo (see the module
    docstring's "On source_geo" section) -- an incident with no source_geo
    at all, exactly like a live deployment today, must degrade to an empty
    list rather than crashing on a missing/None field."""
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-NO-GEO",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/attacks-by-country?days=30")
    assert resp.status_code == 200
    assert resp.json() == {"days": 30, "total": 0, "countries": []}


def test_attacks_by_country_groups_and_sorts_descending_once_source_geo_is_populated(
    api_test_client, fake_cache
):
    """Seeds source_geo directly -- this is what the endpoint will see the
    moment a future geo-IP enrichment plugin starts populating it; the
    aggregation logic itself doesn't care who wrote the field."""
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-AR-1",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            # First AR row carries the full geo -- it must flow through to the
            # country_code/lat/lon the map needs.
            "source_geo": {"country": "Argentina", "country_code": "AR", "lat": -38.4, "lon": -63.6},
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-AR-2",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            # Second AR row has no code/coords: the first non-null per country wins.
            "source_geo": {"country": "Argentina"},
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-RU-1",
            "created_at": _iso(now),
            "status": "open",
            "priority": "critical",
            "source_geo": {"country": "Russia", "country_code": "RU", "lat": 61.5, "lon": 105.3},
            "actions_executed": [],
        },
    )
    # Outside the window -- must not count.
    _seed(
        fake_cache,
        {
            "id": "INC-OLD-CN",
            "created_at": _iso(now - timedelta(days=40)),
            "status": "closed",
            "priority": "low",
            "source_geo": {"country": "China"},
            "actions_executed": [],
        },
    )

    resp = api_test_client.get("/dashboard/attacks-by-country?days=30")
    assert resp.status_code == 200
    body = resp.json()
    assert body["total"] == 3
    assert body["countries"] == [
        {"country": "Argentina", "count": 2, "country_code": "AR", "lat": -38.4, "lon": -63.6},
        {"country": "Russia", "count": 1, "country_code": "RU", "lat": 61.5, "lon": 105.3},
    ]


def test_attacks_by_country_respects_the_limit_param(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for country in ("A", "B", "C"):
        _seed(
            fake_cache,
            {
                "id": f"INC-{country}",
                "created_at": _iso(now),
                "status": "open",
                "priority": "low",
                "source_geo": {"country": country},
                "actions_executed": [],
            },
        )
    resp = api_test_client.get("/dashboard/attacks-by-country?days=30&limit=2")
    assert resp.status_code == 200
    assert len(resp.json()["countries"]) == 2


# ---------------------------------------------------------------------------
# GET /dashboard/incidents-by-agent (Redis incidents' agent_name)
# ---------------------------------------------------------------------------


def test_incidents_by_agent_groups_by_agent_name_and_sorts_descending(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for inc_id, agent_name in (
        ("INC-WEB-1", "web-server-01"),
        ("INC-WEB-2", "web-server-01"),
        ("INC-DB-1", "db-server-02"),
    ):
        _seed(
            fake_cache,
            {
                "id": inc_id,
                "created_at": _iso(now),
                "status": "open",
                "priority": "medium",
                "agent_name": agent_name,
                "actions_executed": [],
            },
        )
    resp = api_test_client.get("/dashboard/incidents-by-agent?days=7")
    assert resp.status_code == 200
    body = resp.json()
    assert body["agents"] == [
        {"agent_name": "web-server-01", "count": 2},
        {"agent_name": "db-server-02", "count": 1},
    ]


def test_incidents_by_agent_ignores_missing_and_unknown_placeholder_agent_names(
    api_test_client, fake_cache
):
    """Mirrors plugins/wazuh/connector.py's literal "unknown" fallback when
    the source alert has no agent block -- that placeholder must not be
    counted as a real reporting host, and an incident with no agent_name
    at all (e.g. an AD-sourced one) must not crash the aggregation."""
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-UNKNOWN-AGENT",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            "agent_name": "unknown",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-NO-AGENT-FIELD",
            "created_at": _iso(now),
            "status": "open",
            "priority": "low",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-by-agent?days=7")
    assert resp.status_code == 200
    assert resp.json()["agents"] == []


def test_incidents_by_agent_respects_the_window_and_limit_params(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-STALE-AGENT",
            "created_at": _iso(now - timedelta(days=10)),
            "status": "closed",
            "priority": "low",
            "agent_name": "stale-host",
            "actions_executed": [],
        },
    )
    for i in range(3):
        _seed(
            fake_cache,
            {
                "id": f"INC-RECENT-AGENT-{i}",
                "created_at": _iso(now),
                "status": "open",
                "priority": "low",
                "agent_name": f"host-{i}",
                "actions_executed": [],
            },
        )
    resp = api_test_client.get("/dashboard/incidents-by-agent?days=7&limit=2")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["agents"]) == 2
    assert all(a["agent_name"] != "stale-host" for a in body["agents"])


# ---------------------------------------------------------------------------
# GET /dashboard/incidents-by-status
# ---------------------------------------------------------------------------


def test_incidents_by_status_zero_fills_known_statuses(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-STATUS-OPEN",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-by-status?days=30")
    assert resp.status_code == 200
    body = resp.json()
    assert body["by_status"]["open"] == 1
    assert body["by_status"]["closed"] == 0  # present, zero-filled
    assert set(body["by_status"].keys()) == {
        "open", "in_progress", "contained", "resolved", "closed",
    }


def test_incidents_by_status_respects_the_window(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-STATUS-OLD",
            "created_at": _iso(now - timedelta(days=40)),
            "status": "closed",
            "priority": "low",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-by-status?days=7")
    assert resp.status_code == 200
    assert resp.json()["by_status"]["closed"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/incidents-daily
# ---------------------------------------------------------------------------


def test_incidents_daily_counts_created_and_resolved_on_their_own_days(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-DAILY-OPEN",
            "created_at": _iso(now),
            "updated_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-DAILY-CLOSED",
            "created_at": _iso(now - timedelta(days=5)),
            "updated_at": _iso(now),
            "status": "closed",
            "priority": "low",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/incidents-daily?days=14")
    assert resp.status_code == 200
    body = resp.json()
    today = now.date().isoformat()
    created_today = next(p["count"] for p in body["created"] if p["date"] == today)
    resolved_today = next(p["count"] for p in body["resolved"] if p["date"] == today)
    assert created_today == 1  # only INC-DAILY-OPEN was created today
    assert resolved_today == 1  # INC-DAILY-CLOSED resolved (updated_at) today, though created 5 days ago


def test_incidents_daily_empty_state_returns_zero_filled_series(api_test_client):
    resp = api_test_client.get("/dashboard/incidents-daily?days=5")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body["created"]) == 5
    assert all(p["count"] == 0 for p in body["created"])
    assert all(p["count"] == 0 for p in body["resolved"])


def test_incidents_daily_supports_the_annual_statistics_window(api_test_client):
    resp = api_test_client.get("/dashboard/incidents-daily?days=365")
    assert resp.status_code == 200
    body = resp.json()
    assert body["days"] == 365
    assert len(body["created"]) == 365
    assert len(body["resolved"]) == 365
    assert all(p["count"] == 0 for p in body["created"] + body["resolved"])


# ---------------------------------------------------------------------------
# GET /dashboard/mttr
# ---------------------------------------------------------------------------


def test_mttr_averages_resolution_time_of_closed_incidents(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-MTTR-A",
            "created_at": _iso(now - timedelta(minutes=60)),
            "updated_at": _iso(now),
            "status": "closed",
            "priority": "high",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-MTTR-B",
            "created_at": _iso(now - timedelta(minutes=20)),
            "updated_at": _iso(now),
            "status": "closed",
            "priority": "low",
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-MTTR-STILL-OPEN",
            "created_at": _iso(now - timedelta(minutes=600)),
            "updated_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/mttr?days=30")
    assert resp.status_code == 200
    body = resp.json()
    assert body["resolved_count"] == 2
    assert body["mttr_minutes"] == 40.0  # (60 + 20) / 2


def test_mttr_is_null_not_zero_when_nothing_closed(api_test_client):
    resp = api_test_client.get("/dashboard/mttr?days=30")
    assert resp.status_code == 200
    body = resp.json()
    assert body["mttr_minutes"] is None
    assert body["resolved_count"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/mitre-techniques
# ---------------------------------------------------------------------------


def test_mitre_techniques_counts_each_technique_across_incidents(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-MITRE-A",
            "created_at": _iso(now),
            "status": "open",
            "priority": "high",
            "mitre_techniques": ["T1110", "T1078"],
            "actions_executed": [],
        },
    )
    _seed(
        fake_cache,
        {
            "id": "INC-MITRE-B",
            "created_at": _iso(now),
            "status": "open",
            "priority": "medium",
            "mitre_techniques": ["T1110"],
            "actions_executed": [],
        },
    )
    resp = api_test_client.get("/dashboard/mitre-techniques?days=30")
    assert resp.status_code == 200
    body = resp.json()
    techniques = {t["technique_id"]: t["count"] for t in body["techniques"]}
    assert techniques["T1110"] == 2
    assert techniques["T1078"] == 1


def test_mitre_techniques_respects_the_limit_param(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for i in range(5):
        _seed(
            fake_cache,
            {
                "id": f"INC-MITRE-LIMIT-{i}",
                "created_at": _iso(now),
                "status": "open",
                "priority": "low",
                "mitre_techniques": [f"T{1000 + i}"],
                "actions_executed": [],
            },
        )
    resp = api_test_client.get("/dashboard/mitre-techniques?days=30&limit=2")
    assert resp.status_code == 200
    assert len(resp.json()["techniques"]) == 2


# ---------------------------------------------------------------------------
# GET /dashboard/alerts-by-severity
# ---------------------------------------------------------------------------


def test_alerts_by_severity_zero_fills_every_rule_level(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed_alert(
        fake_cache,
        {
            "id": "ALERT-SEV-A",
            "timestamp": _iso(now),
            "agent_id": "001",
            "agent_name": "host-1",
            "rule_id": "5712",
            "rule_description": "brute force",
            "rule_level": 10,
        },
    )
    resp = api_test_client.get("/dashboard/alerts-by-severity?days=7")
    assert resp.status_code == 200
    body = resp.json()
    assert body["by_rule_level"]["10"] == 1
    assert body["by_rule_level"]["1"] == 0  # present, zero-filled
    assert set(body["by_rule_level"].keys()) == {str(n) for n in range(1, 16)}


def test_alerts_by_severity_with_no_alert_keys_returns_an_empty_histogram_not_an_error(
    api_test_client,
):
    resp = api_test_client.get("/dashboard/alerts-by-severity?days=7")
    assert resp.status_code == 200
    assert all(count == 0 for count in resp.json()["by_rule_level"].values())


def test_alerts_by_severity_respects_the_window(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed_alert(
        fake_cache,
        {
            "id": "ALERT-SEV-OLD",
            "timestamp": _iso(now - timedelta(days=30)),
            "agent_id": "001",
            "agent_name": "host-1",
            "rule_id": "5712",
            "rule_description": "brute force",
            "rule_level": 12,
        },
    )
    resp = api_test_client.get("/dashboard/alerts-by-severity?days=7")
    assert resp.status_code == 200
    assert resp.json()["by_rule_level"]["12"] == 0


# ---------------------------------------------------------------------------
# GET /dashboard/actions-by-type
# ---------------------------------------------------------------------------


def test_actions_by_type_zero_fills_known_types_and_counts_decided_actions(
    api_test_client, fake_cache
):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        {
            "id": "INC-ACTIONTYPE-A",
            "created_at": _iso(now),
            "updated_at": _iso(now),
            "status": "open",
            "priority": "high",
            "actions_executed": [
                {
                    "action": {"action_type": "block_ip", "target": "1.2.3.4", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now),
                    "approved_by": None,
                },
                {
                    "action": {"action_type": "block_ip", "target": "5.6.7.8", "automated": True},
                    "status": "success",
                    "executed_at": _iso(now),
                    "approved_by": None,
                },
                {
                    "action": {"action_type": "isolate_host", "target": "host-1", "automated": False},
                    "status": "pending_approval",
                    "executed_at": None,
                    "approved_by": None,
                },
            ],
        },
    )
    resp = api_test_client.get("/dashboard/actions-by-type?days=7")
    assert resp.status_code == 200
    body = resp.json()
    assert body["by_action_type"]["block_ip"] == 2
    assert body["by_action_type"]["isolate_host"] == 0  # still pending_approval, excluded
    assert body["by_action_type"]["notify"] == 0  # present, zero-filled
    assert set(body["by_action_type"].keys()) == set(
        ["isolate_host", "block_ip", "disable_user", "reset_password",
         "notify", "quarantine_file", "create_ticket", "escalate"]
    )


# ---------------------------------------------------------------------------
# Batch read: the incident/alert scans use SCAN + MGET (two round trips),
# and a key that vanished or holds garbage between the two is skipped.
# ---------------------------------------------------------------------------


def test_incident_scan_skips_garbled_values_instead_of_failing(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, {"id": "INC-GOOD-1", "created_at": _iso(now), "status": "open", "priority": "low", "actions_executed": []})
    _seed(fake_cache, {"id": "INC-GOOD-2", "created_at": _iso(now), "status": "open", "priority": "low", "actions_executed": []})
    fake_cache.store["incident:INC-GARBLED"] = "{not json"
    resp = api_test_client.get("/incidents?limit=10")
    assert resp.status_code == 200
    assert sorted(i["id"] for i in resp.json()) == ["INC-GOOD-1", "INC-GOOD-2"]
    assert resp.headers["X-Total-Count"] == "2"


def test_mget_json_on_the_real_client_batches_and_skips_missing():
    """``core.cache.RedisClient.mget_json`` against a stub connection: one
    MGET for all keys, ``None`` (expired) and garbled entries dropped."""
    import asyncio
    from core.cache import RedisClient

    calls = []

    class StubConn:
        async def mget(self, keys):
            calls.append(list(keys))
            return ['{"id": "a"}', None, "{broken", '{"id": "d"}']

        async def scan_iter(self, match, count):
            for k in ("incident:a", "incident:b", "incident:c", "incident:d"):
                yield k

    client = RedisClient.__new__(RedisClient)
    client.client = StubConn()
    keys = asyncio.run(client.scan_keys("incident:*"))
    values = asyncio.run(client.mget_json(keys))
    assert calls == [["incident:a", "incident:b", "incident:c", "incident:d"]]  # exactly one MGET
    assert [v["id"] for v in values] == ["a", "d"]
    assert asyncio.run(client.mget_json([])) == []


# ---------------------------------------------------------------------------
# /dashboard/incidents-by-agent-daily -- the "Incidentes por equipo" heatmap
# ---------------------------------------------------------------------------


def test_incidents_by_agent_daily_builds_a_per_host_matrix(api_test_client, fake_cache):
    now = datetime.now(UTC)
    # host-a: two incidents today, one yesterday. host-b: one today. "unknown"
    # and a missing agent_name are skipped (same rule as the totals widget).
    _seed(fake_cache, {"id": "d1", "agent_name": "host-a", "created_at": _iso(now)})
    _seed(fake_cache, {"id": "d2", "agent_name": "host-a", "created_at": _iso(now)})
    _seed(fake_cache, {"id": "d3", "agent_name": "host-a", "created_at": _iso(now - timedelta(days=1))})
    _seed(fake_cache, {"id": "d4", "agent_name": "host-b", "created_at": _iso(now)})
    _seed(fake_cache, {"id": "d5", "agent_name": "unknown", "created_at": _iso(now)})
    _seed(fake_cache, {"id": "d6", "created_at": _iso(now)})

    data = api_test_client.get("/dashboard/incidents-by-agent-daily?days=3&limit=5").json()
    assert data["days"] == 3
    assert len(data["dates"]) == 3  # oldest -> newest, aligned to counts
    by_agent = {a["agent_name"]: a for a in data["agents"]}
    assert set(by_agent) == {"host-a", "host-b"}  # unknown/missing excluded
    # host-a: total 3, busiest cell (today) = 2; counts align to dates.
    assert by_agent["host-a"]["total"] == 3
    assert by_agent["host-a"]["counts"][-1] == 2   # today is the last column
    assert by_agent["host-a"]["counts"][-2] == 1   # yesterday
    assert sum(by_agent["host-a"]["counts"]) == 3
    assert data["max"] == 2  # busiest single cell across the matrix


def test_incidents_by_agent_daily_is_empty_without_incidents(api_test_client, fake_cache):
    data = api_test_client.get("/dashboard/incidents-by-agent-daily").json()
    assert data["agents"] == [] and data["max"] == 0


# ---------------------------------------------------------------------------
# /dashboard/operational-kpis -- AI confidence, action outcomes, guardrail impact
# ---------------------------------------------------------------------------


def test_operational_kpis_aggregates_ai_actions_and_controls(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, {
        "id": "ok1", "created_at": _iso(now), "confidence": 80,
        "actions_executed": [{"status": "executed"}, {"status": "simulated"}],
        "security_controls": [{"rule_id": "r1", "name": "x", "effect": "block", "action_types": []}],
    })
    _seed(fake_cache, {
        "id": "ok2", "created_at": _iso(now), "confidence": 60,
        "actions_executed": [{"status": "failed"}],
    })
    _seed(fake_cache, {"id": "ok3", "created_at": _iso(now)})  # no AI, no actions

    d = api_test_client.get("/dashboard/operational-kpis?days=30").json()
    assert d["incidents"] == 3
    # AI: 2 of 3 analyzed, average of 80 and 60 = 70, coverage 66.7%.
    assert d["ai"]["analyzed"] == 2 and d["ai"]["avg_confidence"] == 70.0
    assert d["ai"]["coverage_pct"] == round(2 / 3 * 100, 1)
    # Actions by outcome.
    assert d["actions"]["executed"] == 1 and d["actions"]["simulated"] == 1 and d["actions"]["failed"] == 1
    assert d["actions"]["total"] == 3
    # Guardrail impact: 1 incident had a control, 1 rule fired.
    assert d["controls"]["incidents_with_control"] == 1 and d["controls"]["rules_fired"] == 1


def test_operational_kpis_empty_window_reports_none_not_zero_pct(api_test_client, fake_cache):
    d = api_test_client.get("/dashboard/operational-kpis").json()
    assert d["incidents"] == 0
    assert d["ai"]["avg_confidence"] is None and d["ai"]["coverage_pct"] is None
    assert d["controls"]["pct"] is None


def test_operational_kpis_adds_response_time_and_rejection_rate(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, {
        "id": "rt1", "created_at": _iso(now - timedelta(minutes=10)),
        "execution_log": [
            {"at": _iso(now - timedelta(minutes=4)), "event": "actions_decided", "approved": ["block_ip"], "rejected": ["disable_user"]},
            {"at": _iso(now - timedelta(minutes=2)), "event": "action_executed"},
        ],
    })
    d = api_test_client.get("/dashboard/operational-kpis?days=30").json()
    # First action ~8 min after creation (10 - 2).
    assert d["response"]["samples"] == 1 and 7.5 <= d["response"]["time_to_action_min"] <= 8.5
    # 1 rejected of 2 decided = 50%.
    assert d["rejection_rate_pct"] == 50.0


def test_incidents_by_source_ip_and_actor_rank_descending(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for i in range(3):
        _seed(fake_cache, {"id": f"ip-a{i}", "created_at": _iso(now), "source_ip": "203.0.113.9", "user": "jdoe"})
    _seed(fake_cache, {"id": "ip-b", "created_at": _iso(now), "source_ip": "198.51.100.2", "user": "asmith"})
    _seed(fake_cache, {"id": "ip-u", "created_at": _iso(now), "source_ip": "unknown", "user": "unknown"})

    ips = api_test_client.get("/dashboard/incidents-by-source-ip").json()["sources"]
    assert ips[0] == {"source_ip": "203.0.113.9", "count": 3}
    assert "unknown" not in [x["source_ip"] for x in ips]
    actors = api_test_client.get("/dashboard/incidents-by-actor").json()["actors"]
    assert actors[0] == {"actor": "jdoe", "count": 3}


def test_open_incident_aging_buckets_only_open_incidents_by_age(api_test_client, fake_cache):
    now = datetime.now(UTC)
    # Open/in-progress incidents across the age buckets.
    _seed(fake_cache, {"id": "ag-fresh", "status": "open", "created_at": _iso(now - timedelta(hours=5))})
    _seed(fake_cache, {"id": "ag-mid", "status": "in_progress", "created_at": _iso(now - timedelta(days=2))})
    _seed(fake_cache, {"id": "ag-week", "status": "open", "created_at": _iso(now - timedelta(days=5))})
    _seed(fake_cache, {"id": "ag-stale", "status": "open", "created_at": _iso(now - timedelta(days=10))})
    # Closed/resolved/contained must NOT count toward the open backlog.
    _seed(fake_cache, {"id": "ag-done", "status": "resolved", "created_at": _iso(now - timedelta(days=20))})
    _seed(fake_cache, {"id": "ag-cont", "status": "contained", "created_at": _iso(now - timedelta(days=30))})

    d = api_test_client.get("/dashboard/open-incident-aging").json()
    assert d["total"] == 4
    counts = {b["label"]: b["count"] for b in d["buckets"]}
    assert counts == {"< 1 día": 1, "1-3 días": 1, "3-7 días": 1, "> 7 días": 1}
    # Oldest OPEN incident is 10 days; the 30-day contained one is excluded.
    assert 9.5 <= d["oldest_days"] <= 10.5


def test_open_incident_aging_empty_when_no_open_incidents(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, {"id": "ag-only-done", "status": "resolved", "created_at": _iso(now - timedelta(days=3))})
    d = api_test_client.get("/dashboard/open-incident-aging").json()
    assert d["total"] == 0 and d["oldest_days"] == 0
    assert [b["count"] for b in d["buckets"]] == [0, 0, 0, 0]
