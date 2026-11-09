"""Incidents queue API.

The SOC L1 analyst's main working screen (``api/static/incidents.html``)
is backed by two routes here:

* ``GET /incidents`` -- lightweight summaries for the queue table.
* ``GET /incidents/{incident_id}`` -- the full incident dict for that
  page's detail panel.

Both reuse ``api/incidents_store.fetch_all_incidents`` (the same Redis
``KEYS incident:*`` scan ``api/dashboard.py``'s ``dashboard_kpis`` uses) --
no new datastore, no pagination machinery beyond simple Python list
slicing. ``GET /incidents`` filters (``status``/``priority``, exact match,
and optional ``pending_approval``) and sorts in Python after the scan, same
"simple is fine at ~300 incidents/day" judgment already applied to the dashboard.

Pagination (added once the live queue crossed ~95 open incidents and the
frontend was rendering every one of them into a single unbroken table --
a 12,000+px page): ``GET /incidents`` takes optional ``limit``/``offset``
query params.

* Default ``limit`` is ``_DEFAULT_LIMIT = 25`` when the caller omits it.
  This is a deliberate BEHAVIOR CHANGE from before pagination existed,
  when every caller silently got up to 200 rows -- that unpaginated-by-
  default response is exactly the bug a live UX audit found (a human
  rendering 95+ table rows onto one unbroken page), so the fix does not
  preserve it as the default. 25 is picked as "one page" because it is
  small enough that rendering it never produces the kind of runaway page
  height that prompted this change, while still being enough rows that a
  human triaging the queue isn't nagged into clicking "load more" every
  few seconds.
* ``_MAX_RESULTS = 200`` remains the absolute ceiling: regardless of what
  ``limit`` a caller requests, the effective limit is clamped to this
  value -- same "this is a table view for a human, not an export" reasoning
  as before, now expressed as a ceiling instead of the only option.
* The JSON body shape is UNCHANGED: ``GET /incidents`` still returns a
  bare list, exactly as before, so every existing caller (including the
  filter tests below) that does ``resp.json()`` and expects a list keeps
  working with zero changes. Pagination metadata (the total count AFTER
  status/priority/pending_approval filtering but BEFORE limit/offset, and whether more
  pages exist) travels on RESPONSE HEADERS instead -- ``X-Total-Count``
  and ``X-Has-More`` -- the same REST pattern GitHub's and other APIs use
  for list endpoints that keep a bare-array body. This was preferred over
  wrapping the body in e.g. ``{"incidents": [...], "total": N}`` because
  that would be a breaking contract change for every existing caller
  (frontend and tests alike) for no benefit this codebase needs today.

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

from fastapi import APIRouter, HTTPException, Request, Response

from api.incidents_store import fetch_all_incidents
from core.cases import case_id_for_incident
from core.entities import historical_context

router = APIRouter()

# The queue table is for a human triaging incidents, not an export -- see
# the module docstring. 200 most-recent-by-created_at is the absolute
# ceiling `limit` can never exceed, no matter what a caller requests.
_MAX_RESULTS = 200

# "One page" when a caller omits `limit` -- see the module docstring for
# why 25 (replaces the old unpaginated-by-default behavior, which is the
# bug this was added to fix).
_DEFAULT_LIMIT = 25


def _sort_key(incident: dict) -> str:
    """``created_at`` as a sortable string; missing/garbled sorts oldest."""
    value = incident.get("created_at")
    return value if isinstance(value, str) and value else ""


# Once an incident is handled (resolved/contained) or closed, any action still
# sitting in ``pending_approval`` is moot -- the analyst decided the incident
# without approving it. Reporting it as "pending" is what made a Resolved row
# still show the "Pendiente" chip (and inflated the approval bell).
_TERMINAL_STATUSES = {"resolved", "contained", "closed"}


def _has_pending_approval(incident: dict) -> bool:
    if incident.get("status") in _TERMINAL_STATUSES:
        return False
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
        # Labels the queue row shows without opening the incident: the MITRE
        # techniques (and whether the AI inferred them) and the model's
        # confidence. Carried here so the list can tag rows -- the detail
        # already had them, the summary did not.
        "mitre_techniques": incident.get("mitre_techniques") or [],
        "mitre_techniques_source": incident.get("mitre_techniques_source"),
        "confidence": incident.get("confidence"),
    }


@router.get("/incidents")
async def list_incidents(
    response: Response,
    request: Request,
    status: str | None = None,
    priority: str | None = None,
    pending_approval: bool = False,
    limit: int | None = None,
    offset: int = 0,
) -> list[dict]:
    """Lightweight incident summaries for the queue table.

    Optional ``status``/``priority`` query params filter by EXACT match
    against the stored ``Incident.status``/``Incident.priority`` strings.
    ``pending_approval=true`` keeps only incidents with a pending action.
    All filters run BEFORE sorting/pagination. Always sorted newest-first
    by ``created_at``.

    ``limit``/``offset`` page through the (filtered, sorted) result.
    ``limit`` defaults to ``_DEFAULT_LIMIT`` and is clamped to
    ``_MAX_RESULTS`` -- see the module docstring for the reasoning behind
    both numbers. The response body stays a bare JSON array (unchanged
    shape); pagination metadata rides on headers instead:

    * ``X-Total-Count`` -- the number of incidents matching the
      status/priority/pending_approval filters, BEFORE limit/offset is applied.
    * ``X-Has-More`` -- ``"true"``/``"false"``, whether ``offset + limit``
      is still short of the total.
    """
    redis_client = request.app.state.redis_client
    incidents = await fetch_all_incidents(redis_client)

    if status is not None:
        incidents = [i for i in incidents if i.get("status") == status]
    if priority is not None:
        incidents = [i for i in incidents if i.get("priority") == priority]
    if pending_approval:
        incidents = [i for i in incidents if _has_pending_approval(i)]

    incidents.sort(key=_sort_key, reverse=True)

    total = len(incidents)
    effective_limit = _DEFAULT_LIMIT if limit is None else max(0, limit)
    effective_limit = min(effective_limit, _MAX_RESULTS)
    offset = max(0, offset)

    page = incidents[offset : offset + effective_limit]

    response.headers["X-Total-Count"] = str(total)
    response.headers["X-Has-More"] = "true" if (offset + len(page)) < total else "false"

    return [_summary(i) for i in page]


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
    # Historical context ("¿ya vimos esta IP/usuario/host?"): looked up live
    # from the entity store so the detail always reflects the latest counts.
    entities = await historical_context(redis_client, incident)
    case_id = await case_id_for_incident(redis_client, incident_id)
    # Same derived flag the list rows carry, so the detail view and the
    # table never disagree about what is waiting for a decision.
    return {
        **incident,
        "has_pending_approval": _has_pending_approval(incident),
        "entities": entities,
        "case_id": case_id,
    }
