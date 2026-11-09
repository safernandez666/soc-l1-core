"""Cases -- correlate related incidents into one actionable unit.

An attack rarely arrives as a single alert: a brute force on a host, then a
successful login, then lateral movement are three incidents that are really one
story. The correlator folds incidents that share a strong entity (IP or
account) within a time window into a **Case**, so the flood of incidents
converges into a handful of things an analyst actually works.

Design decisions (see docs/specs/2026-11-09-casos-entidades-design.md):
- Correlate on IP and account only -- NOT host. A busy server (a DC) would glue
  every unrelated incident on it into one monster case.
- Window is live-configurable (``core.correlation_settings``); it's applied as
  the TTL of the entity->case index, so "within the window" falls out of Redis
  expiry: a shared entity not seen for the window no longer points to the open
  case, and the next incident starts a fresh one.
- A case is OPEN while any member incident is open; it auto-closes when all are
  resolved/contained, and re-opens if a new correlated incident arrives.

Keys:
- ``case:{CASE-YYYYMMDD-NNNN}``   the case record (scanned for the list view).
- ``caseidx:{type}:{value}``      entity -> case_id, TTL = window (correlation).
- ``incident_case:{incident_id}`` incident -> case_id (reverse lookup for the
  incident detail; survives merges without rewriting the incident).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional

from core.entities import TYPE_HOST, TYPE_IP, TYPE_USER, extract_entities

# Entities strong enough to mean "same actor". Host is deliberately excluded.
CORRELATABLE_TYPES = (TYPE_IP, TYPE_USER)

# Cases outlive a single incident's retention so a closed case stays browsable;
# the record's TTL is renewed on every update.
CASE_TTL_SECONDS = 90 * 24 * 3600

# Bound a case's stored blob so a noisy shared IP/account or a chatty rule-burst
# can't grow one case record without limit (and slow every read of it). The
# most recent tail is kept; older members still exist as their own incidents.
_MAX_CASE_INCIDENTS = 500
_MAX_CASE_ENTITIES = 60

_TERMINAL_STATUSES = {"contained", "resolved", "closed"}
_PRIORITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _case_key(case_id: str) -> str:
    return f"case:{case_id}"


def _idx_key(etype: str, value: str) -> str:
    return f"caseidx:{etype}:{value}"


def _incident_case_key(incident_id: str) -> str:
    return f"incident_case:{incident_id}"


def correlatable_entities(incident: dict) -> list[tuple[str, str, str]]:
    """The incident's entities eligible to drive correlation (IP/account)."""
    return [(t, v, d) for t, v, d in extract_entities(incident) if t in CORRELATABLE_TYPES]


def _max_priority(a: Optional[str], b: Optional[str]) -> Optional[str]:
    if _PRIORITY_RANK.get(a or "", 0) >= _PRIORITY_RANK.get(b or "", 0):
        return a or b
    return b


def _merge_entity_lists(existing: list[dict], new: list[tuple[str, str, str]]) -> list[dict]:
    seen = {(e["type"], e["value"]) for e in existing}
    out = list(existing)
    for t, v, d in new:
        if (t, v) not in seen:
            out.append({"type": t, "value": v, "display": d})
            seen.add((t, v))
    return out


async def _gen_case_id(cache: Any) -> str:
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    seq = await cache.incr(f"case_seq:{today}", ttl=90 * 24 * 3600)
    return f"CASE-{today}-{seq:04d}"


async def _new_case(cache: Any, incident: dict, ents: list[tuple[str, str, str]]) -> dict:
    now = _now_iso()
    return {
        "id": await _gen_case_id(cache),
        "status": "open",
        "created_at": now,
        "updated_at": now,
        "incident_ids": [incident["id"]],
        "entities": [{"type": t, "value": v, "display": d} for t, v, d in ents],
        "priority": incident.get("priority"),
        "title": incident.get("title") or "Caso correlacionado",
    }


async def correlate_incident(cache: Any, incident: dict, window_seconds: int) -> Optional[str]:
    """Fold *incident* into an existing correlated Case or open a new one.

    Returns the case id, or ``None`` when the incident has no correlatable
    entity (nothing to group on). Fail-soft at the call site -- correlation is a
    convenience, never a reason to drop an incident.
    """
    incident_id = incident.get("id")
    if not incident_id:
        return None
    ents = correlatable_entities(incident)
    if not ents:
        # Entity-less incident (a system/FIM event with only a host, e.g. a
        # Proxmox node's integrity alert). Fall back to grouping by rule, so the
        # same rule firing across hosts within the window becomes one case.
        return await _correlate_by_rule_burst(cache, incident, window_seconds)

    # Candidate open cases: any case the incident's entities currently point to.
    candidate_ids: list[str] = []
    for t, v, _ in ents:
        cid = await cache.get(_idx_key(t, v))
        if cid and cid not in candidate_ids:
            candidate_ids.append(cid)

    cases = [c for c in [await cache.get_json(_case_key(cid)) for cid in candidate_ids] if c]

    if not cases:
        case = await _new_case(cache, incident, ents)
    else:
        # Primary = oldest case; merge any others into it (an incident that
        # bridges two cases unifies them).
        cases.sort(key=lambda c: c.get("created_at") or "")
        case = cases[0]
        for other in cases[1:]:
            case["incident_ids"] = list(dict.fromkeys(case["incident_ids"] + other.get("incident_ids", [])))
            case["entities"] = _merge_entity_lists(
                case.get("entities", []),
                [(e["type"], e["value"], e.get("display", e["value"])) for e in other.get("entities", [])],
            )
            case["priority"] = _max_priority(case.get("priority"), other.get("priority"))
            for oid in other.get("incident_ids", []):
                await cache.set(_incident_case_key(oid), case["id"], ttl=CASE_TTL_SECONDS)
            await cache.delete(_case_key(other["id"]))
        if incident_id not in case["incident_ids"]:
            case["incident_ids"].append(incident_id)
        case["entities"] = _merge_entity_lists(case.get("entities", []), ents)
        case["priority"] = _max_priority(case.get("priority"), incident.get("priority"))
        case["status"] = "open"  # a fresh active incident (re)opens the case
        case["updated_at"] = _now_iso()

    # Bound the stored blob (keep the recent tail).
    case["incident_ids"] = case["incident_ids"][-_MAX_CASE_INCIDENTS:]
    case["entities"] = case["entities"][-_MAX_CASE_ENTITIES:]

    # Point every case entity at this case and renew the window; link the
    # incident back to the case; persist.
    for e in case["entities"]:
        await cache.set(_idx_key(e["type"], e["value"]), case["id"], ttl=window_seconds)
    await cache.set(_incident_case_key(incident_id), case["id"], ttl=CASE_TTL_SECONDS)
    await cache.set_json(_case_key(case["id"]), case, ttl=CASE_TTL_SECONDS)
    return case["id"]


def _rule_idx_key(rule_id: str) -> str:
    return f"caseidx:rule:{rule_id}"


async def _correlate_by_rule_burst(cache: Any, incident: dict, window_seconds: int) -> Optional[str]:
    """Group entity-less incidents by rule id -- the same rule firing across
    hosts within the window is one "ráfaga" case. Only used when there's no IP
    or account to correlate on, so it never over-groups entity-rich events. The
    affected hosts are kept on the case as display entities."""
    incident_id = incident["id"]
    rule_id = str(incident.get("rule_id") or "").strip()
    if not rule_id:
        return None

    host_ents = [(t, v, d) for t, v, d in extract_entities(incident) if t == TYPE_HOST]
    key = _rule_idx_key(rule_id)
    cid = await cache.get(key)
    case = await cache.get_json(_case_key(cid)) if cid else None

    if not case:
        case = await _new_case(cache, incident, host_ents)
        case["rule_id"] = rule_id
        case["title"] = incident.get("title") or f"Ráfaga de la regla {rule_id}"
    else:
        if incident_id not in case["incident_ids"]:
            case["incident_ids"].append(incident_id)
        case["entities"] = _merge_entity_lists(case.get("entities", []), host_ents)
        case["priority"] = _max_priority(case.get("priority"), incident.get("priority"))
        case["status"] = "open"
        case["updated_at"] = _now_iso()

    case["incident_ids"] = case["incident_ids"][-_MAX_CASE_INCIDENTS:]
    case["entities"] = case["entities"][-_MAX_CASE_ENTITIES:]
    await cache.set(key, case["id"], ttl=window_seconds)
    await cache.set(_incident_case_key(incident_id), case["id"], ttl=CASE_TTL_SECONDS)
    await cache.set_json(_case_key(case["id"]), case, ttl=CASE_TTL_SECONDS)
    return case["id"]


async def case_id_for_incident(cache: Any, incident_id: str) -> Optional[str]:
    try:
        return await cache.get(_incident_case_key(incident_id))
    except Exception:  # noqa: BLE001
        return None


async def refresh_case_status(cache: Any, incident_id: str) -> Optional[dict]:
    """Recompute a case's status after one of its incidents changed state.

    Closes the case when every member incident is terminal
    (contained/resolved/closed), re-opens it otherwise. Returns the updated case
    (or ``None`` if the incident isn't in a case). Fail-soft.
    """
    cid = await case_id_for_incident(cache, incident_id)
    if not cid:
        return None
    case = await cache.get_json(_case_key(cid))
    if not case:
        return None
    statuses = []
    for mid in case.get("incident_ids", []):
        inc = await cache.get_json(f"incident:{mid}")
        statuses.append((inc or {}).get("status") or "open")
    new_status = "closed" if statuses and all(s in _TERMINAL_STATUSES for s in statuses) else "open"
    if new_status != case.get("status"):
        case["status"] = new_status
        case["updated_at"] = _now_iso()
        await cache.set_json(_case_key(cid), case, ttl=CASE_TTL_SECONDS)
    return case


def case_summary(case: dict) -> dict:
    """Light shape for the Cases list."""
    return {
        "id": case.get("id"),
        "status": case.get("status"),
        "priority": case.get("priority"),
        "title": case.get("title"),
        "incident_count": len(case.get("incident_ids") or []),
        "entities": case.get("entities") or [],
        "created_at": case.get("created_at"),
        "updated_at": case.get("updated_at"),
    }
