"""Entity store -- durable records for the real-world objects (IP, account,
host) that appear across incidents, so each incident can show "have we seen
this before?" historical context.

Phase 1 (this module): observe + display only. Every incident, once enriched,
upserts its entities here; the incident detail then looks them up live to show
how often each one has been seen and since when. No scoring influence and no
Cases yet -- those are Phase 2/3 (see docs/specs/2026-11-09-casos-entidades-design.md).

Entities are keyed ``entity:{type}:{normalized_value}`` and live on a 90-day
sliding TTL (renewed on every sighting), so the store outlives a single
incident's retention and can answer "¿ya vimos esta IP?" across weeks. Writes
are idempotent (an incident id is recorded once), so a backfill or a reprocess
can't inflate the counts.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from typing import Any, Optional

# 90-day sliding window: the TTL is re-set on every upsert, so an entity that
# keeps appearing never expires, and one that goes quiet drops off after 90d.
ENTITY_TTL_SECONDS = 90 * 24 * 3600
# Cap the stored id list so a noisy entity can't grow an unbounded record; the
# exact total lives in ``count``, the list is just the recent tail for linking.
_MAX_INCIDENT_IDS = 50

TYPE_IP = "ip"
TYPE_USER = "user"
TYPE_HOST = "host"
ENTITY_TYPES = (TYPE_IP, TYPE_USER, TYPE_HOST)

# Values that are noise, not entities worth remembering.
_IP_DENYLIST = {"127.0.0.1", "::1", "0.0.0.0", "255.255.255.255", "unknown", "-", ""}
_USER_DENYLIST = {"unknown", "-", "", "n/a", "na", "none", "null", "system", "-"}
_HOST_DENYLIST = {"unknown", "-", ""}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_ip(value: Any) -> Optional[str]:
    """A routable IP, or ``None`` for noise (loopback/multicast/private-meta)."""
    if not value:
        return None
    s = str(value).strip()
    if s.lower() in _IP_DENYLIST:
        return None
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    # These are never a meaningful "attacker" to remember across incidents.
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_reserved:
        return None
    return str(ip)


def normalize_user(value: Any) -> Optional[str]:
    """A bare account name, lowercased, stripped of domain (``DOM\\u`` / ``u@dom``)."""
    if not value:
        return None
    s = str(value).strip()
    if "\\" in s:
        s = s.rsplit("\\", 1)[-1]
    if "@" in s:
        s = s.split("@", 1)[0]
    s = s.strip().lower()
    if s in _USER_DENYLIST:
        return None
    return s


def normalize_host(value: Any) -> Optional[str]:
    if not value:
        return None
    s = str(value).strip().lower()
    if s in _HOST_DENYLIST:
        return None
    return s


_NORMALIZERS = {TYPE_IP: normalize_ip, TYPE_USER: normalize_user, TYPE_HOST: normalize_host}


def extract_entities(incident: dict) -> list[tuple[str, str, str]]:
    """Return ``[(type, normalized_value, display)]`` for an incident.

    Display keeps a human-facing form (original IP, original-cased account),
    while the key uses the normalized value so sightings collapse correctly.
    """
    out: list[tuple[str, str, str]] = []

    ip = normalize_ip(incident.get("source_ip"))
    if ip:
        out.append((TYPE_IP, ip, ip))

    raw_user = incident.get("user") or incident.get("actor")
    user = normalize_user(raw_user)
    if user:
        out.append((TYPE_USER, user, str(raw_user).strip()))

    raw_host = incident.get("agent_name") or incident.get("agent_id")
    host = normalize_host(raw_host)
    if host:
        out.append((TYPE_HOST, host, str(raw_host).strip()))

    return out


def _entity_key(etype: str, value: str) -> str:
    return f"entity:{etype}:{value}"


def _reputation_snapshot(incident: dict, etype: str) -> Optional[dict]:
    """A tiny reputation/geo snapshot for IP entities (best-effort, never raises)."""
    if etype != TYPE_IP:
        return None
    snap: dict = {}
    ti = incident.get("threat_intel")
    if isinstance(ti, dict):
        for k in ("score", "verdict", "abuse_confidence", "malicious"):
            if ti.get(k) is not None:
                snap[k] = ti[k]
    geo = incident.get("source_geo")
    if isinstance(geo, dict) and geo.get("country"):
        snap["country"] = geo.get("country")
    return snap or None


async def record_incident_entities(cache: Any, incident: dict) -> None:
    """Upsert the incident's entities into the store. Fail-soft and idempotent.

    Idempotent: an incident id is appended to an entity once, so re-running
    (backfill, reprocess) can't double-count. Fail-soft: a cache error on one
    entity is swallowed -- the entity store is a convenience, never a reason to
    break the pipeline.
    """
    incident_id = incident.get("id")
    if not incident_id:
        return
    now = _now_iso()
    for etype, value, display in extract_entities(incident):
        key = _entity_key(etype, value)
        try:
            rec = await cache.get_json(key)
        except Exception:  # noqa: BLE001
            rec = None
        rec = rec or {
            "type": etype, "value": value, "display": display,
            "first_seen": now, "incident_ids": [], "count": 0,
        }
        ids = rec.get("incident_ids") or []
        if incident_id not in ids:
            ids.append(incident_id)
            rec["count"] = int(rec.get("count", 0)) + 1
        rec["incident_ids"] = ids[-_MAX_INCIDENT_IDS:]
        rec["last_seen"] = now
        rec["display"] = display or rec.get("display") or value
        snap = _reputation_snapshot(incident, etype)
        if snap:
            rec["reputation"] = snap
        try:
            await cache.set_json(key, rec, ttl=ENTITY_TTL_SECONDS)
        except Exception:  # noqa: BLE001
            pass


VERDICTS = ("true_positive", "false_positive", "benign")


async def record_incident_verdict(cache: Any, incident: dict, verdict: str,
                                  previous: Optional[str] = None) -> None:
    """Fold an analyst's verdict on an incident into each of its entities.

    Entities accumulate a verdict tally across the incidents they appear in, so
    a new incident can show "esta IP se cerró como falso positivo N veces" --
    the organizational memory that makes the SOC learn. Moves the tally from
    *previous* to *verdict* when a verdict is changed, so re-judging stays
    consistent. Fail-soft and skips entities not yet in the store.
    """
    if verdict not in VERDICTS and previous not in VERDICTS:
        return
    for etype, value, _ in extract_entities(incident):
        key = _entity_key(etype, value)
        try:
            rec = await cache.get_json(key)
        except Exception:  # noqa: BLE001
            rec = None
        if not rec:
            continue
        tally = rec.get("verdicts") or {}
        if previous in VERDICTS and tally.get(previous, 0) > 0:
            tally[previous] -= 1
            if tally[previous] <= 0:
                tally.pop(previous, None)
        if verdict in VERDICTS:
            tally[verdict] = int(tally.get(verdict, 0)) + 1
        rec["verdicts"] = tally
        try:
            await cache.set_json(key, rec, ttl=ENTITY_TTL_SECONDS)
        except Exception:  # noqa: BLE001
            pass


async def get_entity(cache: Any, etype: str, value: str) -> Optional[dict]:
    """Fetch one entity by (type, value), normalizing the value first."""
    normalizer = _NORMALIZERS.get(etype)
    if normalizer is None:
        return None
    nv = normalizer(value)
    if not nv:
        return None
    try:
        return await cache.get_json(_entity_key(etype, nv))
    except Exception:  # noqa: BLE001
        return None


async def historical_context(cache: Any, incident: dict) -> list[dict]:
    """The incident's entities with their stored history, for the detail view.

    Each item carries ``seen_before`` (``count > 1``) so the UI can highlight a
    recurring entity. Counts/dates come from the store; when the store has no
    record yet (e.g. this very incident hasn't been upserted) it degrades to a
    single sighting rather than erroring.
    """
    this_id = incident.get("id")
    out: list[dict] = []
    for etype, value, display in extract_entities(incident):
        try:
            rec = await cache.get_json(_entity_key(etype, value))
        except Exception:  # noqa: BLE001
            rec = None
        rec = rec or {}
        count = int(rec.get("count", 1) or 1)
        others = [i for i in (rec.get("incident_ids") or []) if i != this_id]
        out.append({
            "type": etype,
            "value": value,
            "display": rec.get("display") or display,
            "count": count,
            "first_seen": rec.get("first_seen"),
            "last_seen": rec.get("last_seen"),
            "other_incident_ids": others[-10:],
            "reputation": rec.get("reputation"),
            "verdicts": rec.get("verdicts") or None,
            "seen_before": count > 1,
        })
    return out


async def backfill_entities(cache: Any, incidents: list[dict]) -> int:
    """One-time seed of the store from existing incidents. Idempotent.

    Guarded by a flag key so it runs once per deployment; returns the number of
    incidents processed (0 when already backfilled). Safe to call on startup.
    """
    flag = "entities:backfilled"
    try:
        if await cache.get_json(flag):
            return 0
    except Exception:  # noqa: BLE001
        pass
    n = 0
    for incident in incidents:
        await record_incident_entities(cache, incident)
        n += 1
    try:
        await cache.set_json(flag, {"done": True, "count": n, "at": _now_iso()}, ttl=ENTITY_TTL_SECONDS)
    except Exception:  # noqa: BLE001
        pass
    return n
