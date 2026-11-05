"""Incidents queue API.

The SOC L1 analyst's main working screen (``api/static/incidents.html``)
is backed by two routes here:

* ``GET /incidents`` -- lightweight summaries for the queue table.
* ``GET /incidents/{incident_id}`` -- the full incident dict for that
  page's detail panel.

Both reuse ``api/incidents_store.fetch_all_incidents`` (the same Redis
``KEYS incident:*`` scan ``api/dashboard.py``'s ``dashboard_kpis`` uses) --
no new datastore, no pagination machinery. ``GET /incidents`` filters
(``status``/``priority``, exact match) and sorts in Python after the scan,
same "simple is fine at ~300 incidents/day" judgment already applied to
the dashboard, and caps the response at the 200 most recent incidents by
``created_at`` descending -- this is a table view for a human, not an
export, and 200 rows is already far more than one analyst triages before
filtering further.

This module deliberately does NOT call ``api/main.py``'s
``_check_api_key``: that function is a local closure defined inside
``create_app`` (not importable, and not exposed on ``app.state``). Reading
the two OTHER routers mounted the same way this one is --
``api/marketplace.py`` and ``api/mitre.py`` -- shows neither of them calls
it either; every one of their routes (``GET /plugins``, ``POST
/plugins/{id}/enable``, ``GET /mitre/coverage``, ...) is reachable with no
key regardless of whether ``SOC_L1_API_KEY`` is set. The key check in this
codebase, as it stands today, is applied only by ``api/main.py``'s OWN
inline routes (``/config``, ``/incidents/{id}/approve``,
``/incidents/{id}/reject``) -- never by a router included via
``app.include_router``. This module matches that existing convention
rather than inventing a new one for just this router.
``tests/test_incidents_api.py`` has a test asserting this (and, for
contrast, that approve/reject on the same app instance DO still require
the key).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from api.incidents_store import fetch_all_incidents

router = APIRouter()

# The queue table is for a human triaging incidents, not an export -- see
# the module docstring. 200 most-recent-by-created_at is the whole cap.
_MAX_RESULTS = 200


def _sort_key(incident: dict) -> str:
    """``created_at`` as a sortable string; missing/garbled sorts oldest."""
    value = incident.get("created_at")
    return value if isinstance(value, str) and value else ""


def _has_pending_approval(incident: dict) -> bool:
    actions = incident.get("actions_executed") or []
    return any(a.get("status") == "pending_approval" for a in actions)


def _summary(incident: dict) -> dict[str, Any]:
    """The lightweight table-row shape -- see the module docstring."""
    return {
        "id": incident.get("id"),
        "title": incident.get("title"),
        "category": incident.get("category"),
        "priority": incident.get("priority"),
        "status": incident.get("status"),
        "risk_score": incident.get("risk_score"),
        "created_at": incident.get("created_at"),
        "agent_name": incident.get("agent_name"),
        "has_pending_approval": _has_pending_approval(incident),
    }


@router.get("/incidents")
async def list_incidents(
    request: Request,
    status: str | None = None,
    priority: str | None = None,
) -> list[dict]:
    """Lightweight incident summaries for the queue table.

    Optional ``status``/``priority`` query params filter by EXACT match
    against the stored ``Incident.status``/``Incident.priority`` strings
    BEFORE sorting/capping. Always sorted newest-first by ``created_at``
    and capped at the 200 most recent incidents -- see the module
    docstring for why.
    """
    redis_client = request.app.state.redis_client
    incidents = await fetch_all_incidents(redis_client)

    if status is not None:
        incidents = [i for i in incidents if i.get("status") == status]
    if priority is not None:
        incidents = [i for i in incidents if i.get("priority") == priority]

    incidents.sort(key=_sort_key, reverse=True)
    incidents = incidents[:_MAX_RESULTS]

    return [_summary(i) for i in incidents]


@router.get("/incidents/{incident_id}")
async def get_incident(incident_id: str, request: Request) -> dict:
    """The full incident dict, exactly as stored in Redis.

    404s if the incident doesn't exist (same ``HTTPException`` pattern as
    ``api/main.py``'s ``approve_action``/``reject_incident``).
    """
    redis_client = request.app.state.redis_client
    incident = await redis_client.get_json(f"incident:{incident_id}")
    if not incident:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident
