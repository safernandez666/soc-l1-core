"""Tests for the incidents queue API (``api/incidents.py``).

Fixture style follows ``tests/test_dashboard_api.py``: the shared
``api_test_client``/``fake_cache`` fixtures from ``tests/conftest.py``,
incidents seeded directly into ``fake_cache`` the same way
``tests/test_dashboard_api.py``/``tests/test_api_main.py`` do.
"""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from api.main import create_app
from plugins.registry import load_registry


def _iso(dt: datetime) -> str:
    return dt.isoformat()


def _seed(fake_cache, incident: dict) -> None:
    asyncio.run(fake_cache.set_json(f"incident:{incident['id']}", incident))


def _incident(incident_id: str, *, created_at: datetime, status="open", priority="medium", **extra) -> dict:
    base = {
        "id": incident_id,
        "title": f"Title for {incident_id}",
        "category": "suspicious_activity",
        "priority": priority,
        "status": status,
        "risk_score": 42,
        "created_at": _iso(created_at),
        "actions_executed": [],
    }
    base.update(extra)
    return base


# ---------------------------------------------------------------------------
# GET /incidents -- list/filter/sort/cap
# ---------------------------------------------------------------------------


def test_list_incidents_sorted_newest_first(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, _incident("INC-OLDEST", created_at=now - timedelta(hours=3)))
    _seed(fake_cache, _incident("INC-NEWEST", created_at=now - timedelta(minutes=1)))
    _seed(fake_cache, _incident("INC-MIDDLE", created_at=now - timedelta(hours=1)))

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    body = resp.json()
    ids = [i["id"] for i in body]
    assert ids == ["INC-NEWEST", "INC-MIDDLE", "INC-OLDEST"]


def test_list_incidents_summary_shape_is_lightweight(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        _incident(
            "INC-SHAPE",
            created_at=now,
            narrative="a very long narrative that should NOT be in the list payload",
        ),
    )

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    (entry,) = resp.json()
    assert set(entry.keys()) == {
        "id",
        "title",
        "category",
        "priority",
        "status",
        "risk_score",
        "created_at",
        "has_pending_approval",
        "agent_name",
        # Row labels (tags) the queue shows without opening the incident.
        "mitre_techniques",
        "mitre_techniques_source",
        "confidence",
    }
    # Still lightweight: the heavy fields stay out of the list.
    assert "narrative" not in entry and "response_plan" not in entry and "enrichment" not in entry


def test_list_incidents_includes_agent_name(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        _incident("INC-AGENT", created_at=now, agent_name="web-server-01", source_ip="10.0.0.5"),
    )

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    (entry,) = resp.json()
    assert entry["agent_name"] == "web-server-01"


def test_list_incidents_capped_at_max_results(api_test_client, fake_cache, monkeypatch):
    import api.incidents as incidents_module

    monkeypatch.setattr(incidents_module, "_MAX_RESULTS", 2)

    now = datetime.now(UTC)
    _seed(fake_cache, _incident("INC-1", created_at=now - timedelta(hours=3)))
    _seed(fake_cache, _incident("INC-2", created_at=now - timedelta(hours=2)))
    _seed(fake_cache, _incident("INC-3", created_at=now - timedelta(hours=1)))

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 2
    assert [i["id"] for i in body] == ["INC-3", "INC-2"]  # newest two only


def test_list_incidents_filter_by_status(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, _incident("INC-OPEN", created_at=now, status="open"))
    _seed(fake_cache, _incident("INC-CLOSED", created_at=now, status="closed"))

    resp = api_test_client.get("/incidents", params={"status": "closed"})
    assert resp.status_code == 200
    body = resp.json()
    assert [i["id"] for i in body] == ["INC-CLOSED"]


def test_list_incidents_filter_by_priority(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, _incident("INC-HIGH", created_at=now, priority="high"))
    _seed(fake_cache, _incident("INC-LOW", created_at=now, priority="low"))

    resp = api_test_client.get("/incidents", params={"priority": "high"})
    assert resp.status_code == 200
    body = resp.json()
    assert [i["id"] for i in body] == ["INC-HIGH"]


def test_list_incidents_filter_by_status_and_priority_combined(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(fake_cache, _incident("INC-MATCH", created_at=now, status="open", priority="critical"))
    _seed(fake_cache, _incident("INC-WRONG-STATUS", created_at=now, status="closed", priority="critical"))
    _seed(fake_cache, _incident("INC-WRONG-PRIORITY", created_at=now, status="open", priority="low"))

    resp = api_test_client.get("/incidents", params={"status": "open", "priority": "critical"})
    assert resp.status_code == 200
    body = resp.json()
    assert [i["id"] for i in body] == ["INC-MATCH"]


def test_list_incidents_empty_state(api_test_client):
    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    assert resp.json() == []


# ---------------------------------------------------------------------------
# GET /incidents -- limit/offset pagination
# ---------------------------------------------------------------------------


def _seed_many(fake_cache, n: int, *, prefix="INC", **extra) -> None:
    """Seed ``n`` incidents, oldest first, newest last (INC-{n-1} is newest)."""
    now = datetime.now(UTC)
    for i in range(n):
        _seed(
            fake_cache,
            _incident(f"{prefix}-{i}", created_at=now - timedelta(minutes=(n - i)), **extra),
        )


def test_list_incidents_default_limit_is_applied_when_omitted(api_test_client, fake_cache):
    _seed_many(fake_cache, 30)

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 25  # _DEFAULT_LIMIT
    assert resp.headers["X-Total-Count"] == "30"
    assert resp.headers["X-Has-More"] == "true"


def test_list_incidents_explicit_limit_and_offset_return_expected_slice(api_test_client, fake_cache):
    _seed_many(fake_cache, 10)

    resp = api_test_client.get("/incidents", params={"limit": 3, "offset": 2})
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 3
    # Newest-first overall order is INC-9, INC-8, ..., INC-0.
    assert [i["id"] for i in body] == ["INC-7", "INC-6", "INC-5"]
    assert resp.headers["X-Total-Count"] == "10"
    assert resp.headers["X-Has-More"] == "true"


def test_list_incidents_offset_past_the_end_has_no_more_pages(api_test_client, fake_cache):
    _seed_many(fake_cache, 5)

    resp = api_test_client.get("/incidents", params={"limit": 10, "offset": 3})
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 2
    assert resp.headers["X-Total-Count"] == "5"
    assert resp.headers["X-Has-More"] == "false"


def test_list_incidents_limit_is_clamped_to_the_hard_cap(api_test_client, fake_cache, monkeypatch):
    import api.incidents as incidents_module

    monkeypatch.setattr(incidents_module, "_MAX_RESULTS", 3)

    _seed_many(fake_cache, 10)

    resp = api_test_client.get("/incidents", params={"limit": 1000})
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 3  # clamped to the (monkeypatched) hard cap, not 1000
    assert resp.headers["X-Total-Count"] == "10"
    assert resp.headers["X-Has-More"] == "true"


def test_list_incidents_total_count_header_reflects_filtered_count(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for i in range(5):
        _seed(fake_cache, _incident(f"INC-OPEN-CRIT-{i}", created_at=now, status="open", priority="critical"))
    for i in range(4):
        _seed(fake_cache, _incident(f"INC-OTHER-{i}", created_at=now, status="closed", priority="low"))

    resp = api_test_client.get(
        "/incidents", params={"status": "open", "priority": "critical", "limit": 2}
    )
    assert resp.status_code == 200
    body = resp.json()
    assert len(body) == 2
    # Total counts the FILTERED set (5), not the unfiltered one (9).
    assert resp.headers["X-Total-Count"] == "5"
    assert resp.headers["X-Has-More"] == "true"


# ---------------------------------------------------------------------------
# has_pending_approval
# ---------------------------------------------------------------------------


def test_has_pending_approval_true_only_when_a_pending_action_exists(api_test_client, fake_cache):
    now = datetime.now(UTC)
    _seed(
        fake_cache,
        _incident(
            "INC-PENDING",
            created_at=now,
            actions_executed=[
                {"action": {"action_type": "block_ip"}, "status": "pending_approval"},
            ],
        ),
    )
    _seed(
        fake_cache,
        _incident(
            "INC-NO-PENDING",
            created_at=now - timedelta(minutes=1),
            actions_executed=[
                {"action": {"action_type": "notify"}, "status": "success"},
            ],
        ),
    )

    resp = api_test_client.get("/incidents")
    assert resp.status_code == 200
    by_id = {i["id"]: i for i in resp.json()}
    assert by_id["INC-PENDING"]["has_pending_approval"] is True
    assert by_id["INC-NO-PENDING"]["has_pending_approval"] is False


def test_list_incidents_filter_by_pending_approval_before_pagination(api_test_client, fake_cache):
    now = datetime.now(UTC)
    for incident_id, minutes_ago, action_status in [
        ("INC-PENDING-NEWEST", 0, "pending_approval"),
        ("INC-PENDING-OLDER", 1, "pending_approval"),
        ("INC-APPROVED", 2, "approved"),
        ("INC-SUCCESS", 3, "success"),
    ]:
        _seed(
            fake_cache,
            _incident(
                incident_id,
                created_at=now - timedelta(minutes=minutes_ago),
                status="open",
                priority="critical",
                actions_executed=[{"status": action_status}],
            ),
        )
    _seed(
        fake_cache,
        _incident(
            "INC-WRONG-STATUS",
            created_at=now,
            status="closed",
            priority="critical",
            actions_executed=[{"status": "pending_approval"}],
        ),
    )

    params = {"pending_approval": True, "status": "open", "priority": "critical", "limit": 1}
    first_page = api_test_client.get("/incidents", params=params)
    assert first_page.status_code == 200
    assert [i["id"] for i in first_page.json()] == ["INC-PENDING-NEWEST"]
    assert first_page.headers["X-Total-Count"] == "2"
    assert first_page.headers["X-Has-More"] == "true"

    second_page = api_test_client.get("/incidents", params={**params, "offset": 1})
    assert second_page.status_code == 200
    assert [i["id"] for i in second_page.json()] == ["INC-PENDING-OLDER"]
    assert second_page.headers["X-Total-Count"] == "2"
    assert second_page.headers["X-Has-More"] == "false"


# ---------------------------------------------------------------------------
# GET /incidents/{id}
# ---------------------------------------------------------------------------


def test_get_incident_detail_returns_the_full_stored_dict(api_test_client, fake_cache):
    now = datetime.now(UTC)
    full = _incident(
        "INC-FULL",
        created_at=now,
        narrative="The attacker tried a brute force login.",
        enrichment_sources=["wazuh", "ad"],
        enrichment={"wazuh": {"foo": "bar"}},
        user_context={"upn": "jdoe@example.com", "display_name": "Jane Doe", "groups": ["IT"]},
        account_resolution="exact",
        mitre_techniques=["T1110"],
        risk_score_basis=["+30 brute force pattern", "+12 after-hours"],
        response_plan={"version": "1.0", "summary": "contain", "actions": []},
        actions_executed=[
            {"action": {"action_type": "block_ip"}, "status": "pending_approval"},
        ],
    )
    _seed(fake_cache, full)

    resp = api_test_client.get("/incidents/INC-FULL")
    assert resp.status_code == 200
    body = resp.json()
    assert body["narrative"] == "The attacker tried a brute force login."
    assert body["enrichment_sources"] == ["wazuh", "ad"]
    assert body["user_context"]["display_name"] == "Jane Doe"
    assert body["account_resolution"] == "exact"
    assert body["risk_score_basis"] == ["+30 brute force pattern", "+12 after-hours"]
    assert body["response_plan"]["summary"] == "contain"
    assert body["actions_executed"][0]["status"] == "pending_approval"


def test_get_incident_detail_404_for_missing_incident(api_test_client):
    resp = api_test_client.get("/incidents/does-not-exist")
    assert resp.status_code == 404


# ---------------------------------------------------------------------------
# API-key gating: must match the existing marketplace.py/mitre.py convention
# (routers mounted via app.include_router do NOT check the key -- only
# api/main.py's own inline routes, /config and approve/reject, do).
# ---------------------------------------------------------------------------


def test_incidents_routes_do_not_require_api_key_matching_marketplace_and_mitre(
    fake_broker, fake_cache, fake_config_service, auth_config_basic, auth_headers
):
    registry = load_registry(Path(__file__).resolve().parent.parent / "plugins")
    app = create_app(
        redis_client=fake_cache,
        broker_client=fake_broker,
        config_service=fake_config_service,
        plugin_registry=registry,
        api_key="s3cret-key",
        auth_config=auth_config_basic,
    )
    client = TestClient(app, headers=auth_headers)

    _seed(fake_cache, _incident("INC-NOAUTH", created_at=datetime.now(UTC)))

    # No X-SOC-L1-API-KEY header sent -- same as GET /plugins or
    # GET /mitre/coverage, these must NOT 401 even though an API key IS
    # configured, because (per our reading of api/main.py) that gate only
    # wraps /config and /incidents/{id}/approve|reject, not routers mounted
    # via app.include_router.
    assert client.get("/incidents").status_code == 200
    assert client.get("/incidents/INC-NOAUTH").status_code == 200
    # approve/reject are authorized by the session too (the machine key
    # used to be demanded there and broke the UI -- see api/main.py's
    # _authorize_incident_action): with no pending action the handler is
    # reached and answers 400, never 401. The key still gates /config writes.
    assert client.post("/incidents/INC-NOAUTH/approve").status_code == 400
    assert client.post("/config/retention_days", json={"value": 1}).status_code == 401


# ---------------------------------------------------------------------------
# Static page smoke test (mirrors tests/test_static_pages_served.py)
# ---------------------------------------------------------------------------


def test_incidents_page_served(api_test_client):
    resp = api_test_client.get("/static/incidents.html")
    assert resp.status_code == 200
    assert "/incidents" in resp.text
