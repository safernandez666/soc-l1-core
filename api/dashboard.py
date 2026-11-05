"""KPI dashboard API.

``GET /dashboard/kpis`` -- the 7 landing-page KPI numbers the dashboard page
(``api/static/dashboard.html``) renders, computed live on every call: a
Redis ``KEYS incident:*`` scan (via ``api/incidents_store.fetch_all_incidents``
-- the same idiom ``tests/integration/test_lab_e2e.py``'s
``poll_until_incident_created`` already uses against ``RedisClient.client``,
now shared with ``api/incidents.py``'s incidents-queue routes) plus the
live plugin registry.

No caching, no pagination, no secondary datastore here -- this platform's
real volume is ~300 incidents/day with a 30-day TTL (``core.constants.
TTL_INCIDENT``), so at most ~9,000 live ``incident:*`` keys. A Redis
``KEYS``/``SCAN`` over that is fast; this is explicitly out of scope per the
user's own scope decision for this feature (see the dispatch brief).

Response shape (field names are deliberately self-explanatory)::

    {
        "generated_at": "<ISO-8601 UTC timestamp this snapshot was computed at>",
        "alerts_today": <int>,       # Incident.created_at within the last 24h
                                      # (inclusive), relative to the server's
                                      # current UTC time.
        "incidents_open": <int>,     # Incident.status != "closed" (i.e. still
                                      # open/in_progress/contained/resolved).
        "pending_approval": <int>,   # incidents with >=1 actions_executed
                                      # entry whose status == "pending_approval"
                                      # -- counts INCIDENTS, not actions: one
                                      # incident with 2 pending actions still
                                      # counts once.
        "actions_today": {
            "total": <int>,          # automated + approved, below -- the two
                                      # are mutually exclusive (see below), so
                                      # this is the real count of distinct
                                      # actions_executed entries executed in
                                      # the last 24h.
            "approved": <int>,       # actions_executed entries EXECUTED in the
                                      # last 24h with approved_by set (a human
                                      # approved it before it ran). Checked
                                      # FIRST: approved_by is decisive -- "did
                                      # a human have to click approve" -- even
                                      # when the underlying action's manifest
                                      # also marks it automated=True (several
                                      # real plans do, e.g. narrator_planner's
                                      # DISABLE_USER/BLOCK_IP/quarantine
                                      # actions: automated=True paired with
                                      # approval_required=True, which starts
                                      # them as pending_approval regardless).
            "automated": <int>,      # actions_executed entries EXECUTED in the
                                      # last 24h whose nested action.automated
                                      # is True AND whose status is one of
                                      # success/failed/simulated AND that are
                                      # NOT already counted in "approved" above
                                      # (no approved_by set) -- it actually ran
                                      # without a human ever approving it.
        },
        "open_by_priority": {        # breakdown of `incidents_open` above by
                                      # Incident.priority.
            "critical": <int>, "high": <int>, "medium": <int>, "low": <int>
        },
        "mitre_coverage": {           # api/mitre.py's compute_mitre_coverage(),
                                       # reused verbatim -- see that module.
            "covered_count": <int>,
            "total": <int>,
        },
        "connectors_active": <int>,  # enabled plugins, of any type (connector/
                                      # enricher/action) -- same is_plugin_enabled
                                      # check api/mitre.py uses, no duplicated logic.
    }
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Request

from api.incidents_store import fetch_all_incidents
from api.mitre import compute_mitre_coverage
from api.plugin_state import is_plugin_enabled

router = APIRouter()

_OPEN_PRIORITIES = ("critical", "high", "medium", "low")
_RAN_WITHOUT_APPROVAL_STATUSES = ("success", "failed", "simulated")


def _parse_iso(value: Any) -> datetime | None:
    """Best-effort parse of a stored ISO-8601 timestamp; ``None`` if missing/garbled."""
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed


@router.get("/dashboard/kpis")
async def dashboard_kpis(request: Request) -> dict:
    """Compute and return the 7 dashboard KPIs. See module docstring for the
    exact response shape."""
    redis_client = request.app.state.redis_client
    registry = request.app.state.plugin_registry
    config_service = request.app.state.config_service

    now = datetime.now(UTC)
    cutoff_24h = now - timedelta(hours=24)

    incidents = await fetch_all_incidents(redis_client)

    alerts_today = 0
    incidents_open = 0
    pending_approval = 0
    open_by_priority = dict.fromkeys(_OPEN_PRIORITIES, 0)
    actions_automated = 0
    actions_approved = 0

    for incident in incidents:
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is not None and created_at >= cutoff_24h:
            alerts_today += 1

        is_open = incident.get("status") != "closed"
        if is_open:
            incidents_open += 1
            priority = incident.get("priority")
            if priority in open_by_priority:
                open_by_priority[priority] += 1

        actions = incident.get("actions_executed") or []
        if any(a.get("status") == "pending_approval" for a in actions):
            pending_approval += 1

        for entry in actions:
            executed_at = _parse_iso(entry.get("executed_at"))
            if executed_at is None or executed_at < cutoff_24h:
                continue
            # Mutually exclusive buckets: approved_by is checked FIRST and
            # wins even when the nested action is ALSO marked automated=True
            # (narrator_planner.py pairs automated=True with
            # approval_required=True for several real plans -- e.g. brute
            # force's DISABLE_USER, data exfiltration's BLOCK_IP, and every
            # quarantine_file action -- which narrator_agent.py's
            # _initial_status starts as "pending_approval" regardless of the
            # automated flag, so a human DID have to approve it). Without
            # this precedence an action counted in both buckets, inflating
            # "total" above the real number of distinct executed actions.
            if entry.get("approved_by"):
                actions_approved += 1
                continue
            nested_action = entry.get("action") or {}
            if nested_action.get("automated") is True and entry.get("status") in (
                _RAN_WITHOUT_APPROVAL_STATUSES
            ):
                actions_automated += 1

    connectors_active = 0
    for plugin_id in registry:
        if await is_plugin_enabled(config_service, plugin_id):
            connectors_active += 1

    coverage = await compute_mitre_coverage(registry, config_service)

    return {
        "generated_at": now.isoformat(),
        "alerts_today": alerts_today,
        "incidents_open": incidents_open,
        "pending_approval": pending_approval,
        "actions_today": {
            "total": actions_automated + actions_approved,
            "automated": actions_automated,
            "approved": actions_approved,
        },
        "open_by_priority": open_by_priority,
        "mitre_coverage": {
            "covered_count": coverage["covered_count"],
            "total": coverage["total"],
        },
        "connectors_active": connectors_active,
    }
