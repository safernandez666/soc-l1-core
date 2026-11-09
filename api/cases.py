"""Cases API -- the correlated view over incidents.

Read-only: cases are written by the correlator (``core.cases``) in the
enrichment stage and by the resolve endpoint's lifecycle refresh. Here we only
list them and expand one with its member incidents.
"""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, HTTPException, Request

from core.cases import CASE_TTL_SECONDS, case_summary
from core.constants import TTL_INCIDENT

router = APIRouter()

_TERMINAL = {"resolved", "contained", "closed"}

# Open cases first, then most-recently-updated.
_STATUS_ORDER = {"open": 0, "closed": 1}


def _incident_row(incident: dict) -> dict:
    return {
        "id": incident.get("id"),
        "title": incident.get("title"),
        "priority": incident.get("priority"),
        "status": incident.get("status"),
        "risk_score": incident.get("risk_score"),
        "created_at": incident.get("created_at"),
        "agent_name": incident.get("agent_name"),
    }


@router.get("/cases")
async def list_cases(request: Request) -> list[dict]:
    """All cases, open first then newest. Light rows for the list view."""
    cache = request.app.state.redis_client
    keys = await cache.scan_keys("case:CASE-*")
    cases = [c for c in await cache.mget_json(keys) if c]
    cases.sort(
        key=lambda c: (_STATUS_ORDER.get(c.get("status"), 9), c.get("updated_at") or ""),
    )
    # open-first (asc status rank) but newest-first within each group:
    cases.sort(key=lambda c: c.get("updated_at") or "", reverse=True)
    cases.sort(key=lambda c: _STATUS_ORDER.get(c.get("status"), 9))
    return [case_summary(c) for c in cases]


@router.get("/cases/{case_id}")
async def get_case(case_id: str, request: Request) -> dict:
    """A case with its member incidents expanded."""
    cache = request.app.state.redis_client
    case = await cache.get_json(f"case:{case_id}")
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")
    incidents = []
    for iid in case.get("incident_ids") or []:
        inc = await cache.get_json(f"incident:{iid}")
        if inc:
            incidents.append(_incident_row(inc))
    incidents.sort(key=lambda i: i.get("created_at") or "", reverse=True)
    return {**case_summary(case), "incidents": incidents}


@router.post("/cases/{case_id}/close")
async def close_case(case_id: str, request: Request) -> dict:
    """Close a case and resolve its still-open incidents in one move.

    Each member incident that isn't already terminal is moved to ``resolved``
    (with a timeline entry noting it was closed with the case), then the case
    itself is marked ``closed``. Incidents already handled are left as they are.
    """
    cache = request.app.state.redis_client
    case = await cache.get_json(f"case:{case_id}")
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    user = (getattr(request.state, "user", None) or {}).get("username") or "operator"
    now = datetime.now(timezone.utc).isoformat()
    resolved = 0
    for iid in case.get("incident_ids") or []:
        inc = await cache.get_json(f"incident:{iid}")
        if not inc or inc.get("status") in _TERMINAL:
            continue
        prev = inc.get("status")
        inc["status"] = "resolved"
        inc["updated_at"] = now
        inc["execution_log"] = list(inc.get("execution_log") or []) + [{
            "at": now, "event": "incident_resolved", "by": user,
            "from_status": prev, "to_status": "resolved",
            "note": f"Cerrado junto con el caso {case_id}",
        }]
        await cache.set_json(f"incident:{iid}", inc, ttl=TTL_INCIDENT)
        resolved += 1

    case["status"] = "closed"
    case["updated_at"] = now
    await cache.set_json(f"case:{case_id}", case, ttl=CASE_TTL_SECONDS)
    return {**case_summary(case), "incidents_resolved": resolved}
