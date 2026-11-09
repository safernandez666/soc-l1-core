"""Case reports -- a structured, client-ready summary of a correlated Case.

``GET /cases/{id}/report`` aggregates the case and its incidents into one
document: an executive summary (LLM when configured, heuristic otherwise), the
involved entities with their history, a merged timeline, the MITRE techniques
seen, and the actions taken. The frontend (``reporte.html``) renders it as a
print view the analyst saves to PDF -- no server-side PDF dependency.

Everything but the summary is deterministic, straight from the stored data, so
the report never invents facts; the LLM only phrases the overview.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Request

from core import llm_settings
from core.cases import case_summary
from core.entities import get_entity

logger = structlog.get_logger()
router = APIRouter()

_SUMMARY_CACHE_TTL = 3600

_MITRE_NAMES: dict[str, str] = {}  # (optional future: id -> name)


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _incident_actions(incident: dict) -> list[dict]:
    out = []
    for a in incident.get("actions_executed") or []:
        out.append({
            "incident_id": incident.get("id"),
            "action_type": a.get("action_type") or a.get("type"),
            "status": a.get("status"),
            "result": a.get("result") or a.get("detail"),
        })
    return out


def _incident_block(incident: dict) -> dict:
    return {
        "id": incident.get("id"),
        "title": incident.get("title"),
        "priority": incident.get("priority"),
        "status": incident.get("status"),
        "verdict": incident.get("verdict"),
        "risk_score": incident.get("risk_score"),
        "category": incident.get("category"),
        "created_at": incident.get("created_at"),
        "agent_name": incident.get("agent_name"),
        "source_ip": incident.get("source_ip"),
        "user": incident.get("user"),
        "mitre_techniques": incident.get("mitre_techniques") or [],
        "narrative": incident.get("narrative"),
        "risk_score_basis": incident.get("risk_score_basis") or [],
        "security_controls": incident.get("security_controls") or [],
        "actions": _incident_actions(incident),
    }


def _timeline(incidents: list[dict]) -> list[dict]:
    events: list[dict] = []
    for inc in incidents:
        iid = inc.get("id")
        if inc.get("created_at"):
            events.append({"at": inc["created_at"], "incident_id": iid,
                           "event": "incident_created", "text": f"Incidente creado: {inc.get('title') or iid}"})
        for e in inc.get("execution_log") or []:
            events.append({"at": e.get("at"), "incident_id": iid,
                           "event": e.get("event"), "text": _event_text(e)})
    events = [e for e in events if e.get("at")]
    events.sort(key=lambda e: e["at"])
    return events


def _event_text(e: dict) -> str:
    ev = e.get("event") or ""
    if ev == "incident_resolved":
        return f"Incidente {e.get('to_status', 'resuelto')}" + (f": {e.get('note')}" if e.get("note") else "")
    if ev == "action_executed":
        return f"Acción ejecutada: {e.get('action_type', '')}".strip()
    if ev == "actions_decided":
        appr = ", ".join(e.get("approved") or []) or "—"
        rej = ", ".join(e.get("rejected") or []) or "—"
        return f"Acciones decididas · aprobadas: {appr} · rechazadas: {rej}"
    return ev.replace("_", " ") or "Evento"


def _heuristic_summary(case: dict, incidents: list[dict], mitre: list[str], action_count: int) -> str:
    ents = ", ".join(f"{e.get('display') or e.get('value')}" for e in case.get("entities", [])) or "entidades compartidas"
    prio = {"critical": "crítica", "high": "alta", "medium": "media", "low": "baja"}.get(case.get("priority"), case.get("priority") or "—")
    tech = ", ".join(mitre) if mitre else "ninguna técnica MITRE etiquetada"
    estado = "abierto" if case.get("status") == "open" else "cerrado"
    n = len(incidents)
    return (
        f"El caso {case.get('id')} está {estado} con prioridad {prio} y agrupa "
        f"{n} incidente{'s' if n != 1 else ''} correlacionado{'s' if n != 1 else ''} "
        f"por {ents}. Técnicas observadas: {tech}. "
        f"Se registraron {action_count} acción{'es' if action_count != 1 else ''} de respuesta."
    )


def _extract_summary(raw: str) -> str:
    raw = (raw or "").strip()
    if not raw:
        return ""
    fenced = re.sub(r"^```[a-zA-Z]*\n?|\n?```$", "", raw).strip()
    for candidate in (fenced, raw):
        try:
            obj = json.loads(candidate)
            if isinstance(obj, dict) and obj.get("summary"):
                return str(obj["summary"]).strip()
        except (ValueError, TypeError):
            pass
    m = re.search(r'"summary"\s*:\s*"([^"]+)"', raw)
    if m:
        return m.group(1).strip()
    return fenced or raw


async def _summary(case: dict, incidents: list[dict], mitre: list[str], action_count: int,
                   config_service: Any, redis_client: Any) -> dict:
    heuristic = _heuristic_summary(case, incidents, mitre, action_count)
    cfg = await llm_settings.effective_config(config_service)
    state = llm_settings.describe(cfg)
    if not state["configured"]:
        return {"mode": "heuristic", "text": heuristic}

    digest = hashlib.sha256(
        json.dumps({"c": case.get("id"), "u": case.get("updated_at"),
                    "i": sorted(i.get("id") for i in incidents)}, sort_keys=True).encode()
    ).hexdigest()[:16]
    cache_key = f"report:summary:{case.get('id')}:{digest}"
    cached = await redis_client.get_json(cache_key)
    if cached:
        return cached

    prompt = (
        "Sos un analista SOC. Redactá un resumen ejecutivo en español (2-3 oraciones, "
        "tono profesional, sin markdown) de este caso de seguridad para un reporte a un "
        "cliente. Respondé SOLO JSON: {\"summary\": \"...\"}.\n\n"
        f"Caso: {case.get('id')} | estado {case.get('status')} | prioridad {case.get('priority')}\n"
        f"Entidades: {[e.get('display') or e.get('value') for e in case.get('entities', [])]}\n"
        f"MITRE: {mitre}\n"
        f"Incidentes: {[{'id': i.get('id'), 'titulo': i.get('title'), 'categoria': i.get('category')} for i in incidents]}\n"
        f"Acciones de respuesta registradas: {action_count}\n"
    )
    try:
        raw = await llm_settings.build_client(cfg).generate_strict(prompt)
        text = _extract_summary(raw) or heuristic
        result = {"mode": "llm", "provider": state["provider"], "model": state["model"], "text": text}
        await redis_client.set_json(cache_key, result, ttl=_SUMMARY_CACHE_TTL)
        return result
    except Exception as exc:  # noqa: BLE001
        logger.warning("report_summary_llm_failed", case=case.get("id"), error=str(exc))
        return {"mode": "heuristic", "text": heuristic}


@router.get("/cases/{case_id}/report")
async def case_report(case_id: str, request: Request) -> dict:
    cache = request.app.state.redis_client
    case = await cache.get_json(f"case:{case_id}")
    if not case:
        raise HTTPException(status_code=404, detail="Case not found")

    incidents = []
    for iid in case.get("incident_ids") or []:
        inc = await cache.get_json(f"incident:{iid}")
        if inc:
            incidents.append(inc)
    incidents.sort(key=lambda i: i.get("created_at") or "")

    # Entities with their store history.
    entities = []
    for e in case.get("entities", []):
        rec = await get_entity(cache, e.get("type"), e.get("value")) or {}
        entities.append({
            "type": e.get("type"), "value": e.get("value"),
            "display": e.get("display") or e.get("value"),
            "count": rec.get("count"), "first_seen": rec.get("first_seen"),
        })

    mitre: list[str] = []
    for inc in incidents:
        for t in inc.get("mitre_techniques") or []:
            if t not in mitre:
                mitre.append(t)

    blocks = [_incident_block(i) for i in incidents]
    actions = [a for b in blocks for a in b["actions"]]
    summary = await _summary(case, incidents, mitre, len(actions),
                             request.app.state.config_service, cache)

    return {
        "case": case_summary(case),
        "generated_at": datetime.now(UTC).isoformat(),
        "summary": summary,
        "entities": entities,
        "mitre": mitre,
        "incidents": blocks,
        "timeline": _timeline(incidents),
        "actions": actions,
    }
