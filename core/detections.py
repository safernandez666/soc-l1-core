"""Detection catalog -- the inventory of Wazuh rules actually firing in this
deployment, mapped to MITRE ATT&CK, so an operator can answer "¿qué puede
detectar mi SOC y qué le falta?" at the rule level.

The MITRE page shows which techniques have been *observed*; this is the
complementary, rule-centric view: every distinct rule that reaches the
connector is recorded here with its level and MITRE tags, building a living
catalog of the client's detection coverage. It is event-driven (we don't pull
the full ruleset from the Wazuh API), so it reflects the rules that have fired
-- which is exactly "what is detecting things for you".

Records are keyed ``detection:{rule_id}`` on a 90-day sliding TTL, like the
entity store, and writes are idempotent per rule.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from core.mitre_ids import normalize_technique_ids

DETECTION_TTL_SECONDS = 90 * 24 * 3600


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _key(rule_id: str) -> str:
    return f"detection:{rule_id}"


def _field(alert: Any, name: str, default: Any = None) -> Any:
    if isinstance(alert, dict):
        return alert.get(name, default)
    return getattr(alert, name, default)


def _base_technique(tid: str) -> str:
    """Top-level technique id (``T1110.001`` -> ``T1110``) for coverage counts."""
    return str(tid).split(".")[0].upper()


async def record_detection(cache: Any, alert: Any) -> None:
    """Upsert the rule behind *alert* into the catalog. Fail-soft, idempotent.

    Called for every alert (even deduplicated ones -- a repeat still means the
    rule is active), so the catalog is the set of rules that actually fire."""
    rule_id = str(_field(alert, "rule_id") or "").strip()
    if not rule_id:
        return
    now = _now_iso()
    try:
        rec = await cache.get_json(_key(rule_id))
    except Exception:  # noqa: BLE001
        rec = None
    rec = rec or {"rule_id": rule_id, "count": 0, "first_seen": now}
    rec["description"] = _field(alert, "rule_description") or rec.get("description") or ""
    level = _field(alert, "rule_level")
    if level is not None:
        rec["level"] = level
    techniques = normalize_technique_ids(list(_field(alert, "mitre_techniques") or []))
    merged = list(dict.fromkeys((rec.get("mitre") or []) + techniques))
    rec["mitre"] = merged
    rec["count"] = int(rec.get("count", 0)) + 1
    rec["last_seen"] = now
    try:
        await cache.set_json(_key(rule_id), rec, ttl=DETECTION_TTL_SECONDS)
    except Exception:  # noqa: BLE001
        pass


async def load_catalog(cache: Any) -> list[dict]:
    """Every recorded detection rule, most-active first."""
    try:
        keys = await cache.scan_keys("detection:*")
        rules = [r for r in await cache.mget_json(keys) if r]
    except Exception:  # noqa: BLE001
        return []
    rules.sort(key=lambda r: (r.get("count") or 0), reverse=True)
    return rules


def coverage_from_catalog(rules: list[dict], total_techniques: int) -> dict:
    """Which base MITRE techniques the catalog's rules cover, vs the ATT&CK total."""
    covered: set[str] = set()
    per_technique: dict[str, int] = {}
    for rule in rules:
        for tid in rule.get("mitre") or []:
            base = _base_technique(tid)
            covered.add(base)
            per_technique[base] = per_technique.get(base, 0) + 1
    covered_count = len(covered)
    pct = round(covered_count / total_techniques * 100, 1) if total_techniques else 0.0
    techniques = [{"id": t, "rule_count": per_technique[t]} for t in sorted(covered)]
    return {
        "covered_count": covered_count,
        "total": total_techniques,
        "pct": pct,
        "techniques": techniques,
    }


async def backfill_detections(cache: Any, incidents: list[dict]) -> int:
    """Seed the catalog from existing incidents (they carry rule_id + MITRE), so
    a fresh deploy at a client isn't empty. Guarded by a flag; idempotent."""
    flag = "detections:backfilled"
    try:
        if await cache.get_json(flag):
            return 0
    except Exception:  # noqa: BLE001
        pass
    n = 0
    for inc in incidents:
        if inc.get("rule_id"):
            # Incidents store the rule description as the title.
            await record_detection(cache, {
                "rule_id": inc.get("rule_id"),
                "rule_description": inc.get("title"),
                "rule_level": inc.get("rule_level"),
                "mitre_techniques": inc.get("mitre_techniques") or [],
            })
            n += 1
    try:
        await cache.set_json(flag, {"done": True, "count": n, "at": _now_iso()}, ttl=DETECTION_TTL_SECONDS)
    except Exception:  # noqa: BLE001
        pass
    return n
