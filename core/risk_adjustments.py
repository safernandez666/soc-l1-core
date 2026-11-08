"""Risk-score adjustments: operator rules that raise OR LOWER an incident's
score from context the raw Wazuh level can't know.

The scorer alone only ADDS points (MITRE, off-hours, sensitive net). But some
context makes an event MORE benign: an administrator's after-hours VPN login
is expected, so it should score lower; an attack from a known-bad IP should
score higher. These rules express that, referencing the named entity lists
(``core.entity_lists``), and are applied at triage with a line in the
risk-score breakdown so the number stays auditable.

A rule::

    {
      "id": "...", "name": "VPN admin fuera de hora (esperado)",
      "enabled": true,
      "adjust": -15,                       # points; negative lowers, positive raises
      "categories": ["vpn"],               # [] / absent = any category
      "off_hours": true,                   # true/false/absent: require off-/in-hours or ignore
      "actor_in_lists": ["admins"],        # the actor login must be in ANY of these lists
      "source_ip_in_lists": [],            # the source IP must be in ANY of these lists
      "reason": "Acceso VPN de administrador fuera de hora: esperado"
    }

Stored in ``runtime_config`` under ``RISK_ADJUSTMENTS_KEY``.
"""

from __future__ import annotations

from typing import Any, Optional

from core.entity_lists import lists_matching

RISK_ADJUSTMENTS_KEY = "risk_adjustments"


def normalize_adjustment(raw: dict, *, existing: Optional[dict] = None) -> dict:
    name = str(raw.get("name") or (existing or {}).get("name") or "").strip()
    if not name:
        raise ValueError("El ajuste necesita un nombre")
    try:
        adjust = int(raw.get("adjust", (existing or {}).get("adjust", 0)))
    except (TypeError, ValueError):
        raise ValueError("adjust debe ser un número entero (positivo sube, negativo baja)")
    if adjust == 0:
        raise ValueError("adjust no puede ser 0")
    actor_lists = [str(x) for x in (raw.get("actor_in_lists") or (existing or {}).get("actor_in_lists") or [])]
    source_lists = [str(x) for x in (raw.get("source_ip_in_lists") or (existing or {}).get("source_ip_in_lists") or [])]
    categories = [str(x) for x in (raw.get("categories") or (existing or {}).get("categories") or [])]
    off_hours = raw.get("off_hours", (existing or {}).get("off_hours"))
    if off_hours not in (True, False, None):
        off_hours = None
    # A rule with no condition at all would blanket-adjust every incident --
    # refuse it, that is never what an operator means.
    if not actor_lists and not source_lists and not categories and off_hours is None:
        raise ValueError("El ajuste necesita al menos una condición (lista, categoría u horario)")
    import uuid
    return {
        "id": (existing or {}).get("id") or raw.get("id") or f"adj-{uuid.uuid4().hex[:8]}",
        "name": name,
        "enabled": bool(raw.get("enabled", (existing or {}).get("enabled", True))),
        "adjust": adjust,
        "categories": categories,
        "off_hours": off_hours,
        "actor_in_lists": actor_lists,
        "source_ip_in_lists": source_lists,
        "reason": str(raw.get("reason") or (existing or {}).get("reason") or name),
    }


def apply_adjustments(
    *,
    category: Any,
    is_off_hours: bool,
    actor: Any,
    source_ip: Any,
    adjustments: Any,
    lists_by_id: dict,
) -> tuple[int, list[str]]:
    """Total delta and one breakdown line per adjustment that fired."""
    delta = 0
    terms: list[str] = []
    for rule in adjustments or []:
        if not rule.get("enabled", True):
            continue
        categories = rule.get("categories") or []
        if categories and str(category) not in categories:
            continue
        off_hours = rule.get("off_hours")
        if off_hours is True and not is_off_hours:
            continue
        if off_hours is False and is_off_hours:
            continue

        context: list[str] = []
        actor_lists = rule.get("actor_in_lists") or []
        if actor_lists:
            hits = lists_matching(lists_by_id, actor_lists, actor)
            if not hits:
                continue
            context.append("actor en " + ", ".join(hits))
        source_lists = rule.get("source_ip_in_lists") or []
        if source_lists:
            hits = lists_matching(lists_by_id, source_lists, source_ip)
            if not hits:
                continue
            context.append("IP en " + ", ".join(hits))

        try:
            adjust = int(rule.get("adjust") or 0)
        except (TypeError, ValueError):
            continue
        if adjust == 0:
            continue
        delta += adjust
        sign = "+" if adjust > 0 else ""
        reason = rule.get("reason") or rule.get("name") or "ajuste de contexto"
        suffix = f" ({'; '.join(context)})" if context else ""
        terms.append(f"{sign}{adjust} {reason}{suffix}")
    return delta, terms


async def load_adjustments(config_service: Any) -> list[dict]:
    if config_service is None:
        return []
    try:
        stored = await config_service.get(RISK_ADJUSTMENTS_KEY, default=[])
    except Exception:  # noqa: BLE001
        return []
    if isinstance(stored, dict):
        stored = stored.get("rules", [])
    return list(stored) if isinstance(stored, list) else []
