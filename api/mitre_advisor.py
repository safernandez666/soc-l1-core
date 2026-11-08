"""MITRE ATT&CK advisor: what this SOC should prioritise, from its own data.

``GET /mitre/advisor?days=30`` crosses two facts the platform already has:

- OBSERVED: the techniques the incidents of the last *days* days carried
  (``Incident.mitre_techniques``, tagged by the source connector), with
  counts, categories and the last time each was seen;
- COVERED: the techniques the ENABLED plugins declare in their manifests
  (``compute_mitre_coverage``), plus what the DISABLED plugins would cover.

From those it derives the gaps (seen, not covered), the idle coverage
(covered, never seen) and how many incidents arrived untagged. When an LLM is
configured (Configuración → Análisis con IA) the model turns that evidence
into a prioritised recommendation with a rationale; without one, the same
evidence is ranked deterministically and the response says so (``mode``).
The model only ever ranks ids that appear in the evidence: it cannot invent
a technique this SOC never saw and no plugin covers.

The result is cached in Redis for an hour (the model call costs money and
the evidence moves slowly); ``?refresh=1`` recomputes.
"""

from __future__ import annotations

import asyncio
import json
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

import structlog
from fastapi import APIRouter, HTTPException, Request

from api.incidents_store import fetch_all_incidents
from api.mitre import _load_matrix, compute_mitre_coverage
from api.plugin_state import is_plugin_enabled
from core import llm_settings
from core.constants import TTL_INCIDENT
from core.mitre_ids import (
    AI_TAG_CACHE_KEY,
    AI_TAG_CACHE_TTL,
    incident_fingerprint,
    is_known_technique,
    normalize_technique_ids,
    parent_technique,
)

router = APIRouter()
logger = structlog.get_logger()

CACHE_KEY = "mitre:advisor:{days}"
CACHE_TTL = 3600
MAX_DAYS = 365
PRIORITIES = ("alta", "media", "baja")

NOTICE_HEURISTIC = (
    "Recomendación por reglas (sin IA): ordenada por cuántas veces apareció cada técnica. "
    "Configurá un proveedor en Configuración → Análisis con IA para una recomendación con fundamento."
)


def _parse_iso(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


async def mitre_evidence(registry: dict, config_service: Any, redis_client: Any, days: int) -> dict:
    """The facts, with nothing interpreted yet."""
    matrix = _load_matrix()
    by_id = {t["id"]: t for t in matrix.get("techniques", [])}
    coverage = await compute_mitre_coverage(registry, config_service)
    covered = set(coverage["covered"])

    plugins = []
    for plugin_id, loaded in registry.items():
        manifest = loaded.manifest
        plugins.append({
            "id": plugin_id,
            "label": getattr(manifest, "label", plugin_id) or plugin_id,
            "enabled": await is_plugin_enabled(config_service, plugin_id),
            "techniques": list(manifest.mitre_techniques),
            "action_types": list(getattr(manifest, "action_types", []) or []),
        })

    since_date = (datetime.now(UTC) - timedelta(days=days - 1)).date()
    counts: Counter[str] = Counter()
    last_seen: dict[str, datetime] = {}
    categories: dict[str, Counter[str]] = {}
    samples: dict[str, list[str]] = {}
    in_window = 0
    untagged = 0
    tagged_by_ai = 0
    for incident in await fetch_all_incidents(redis_client):
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is None or created_at.date() < since_date:
            continue
        in_window += 1
        # Only real ids: older incidents carried tactic/technique NAMES too.
        techniques = normalize_technique_ids(incident.get("mitre_techniques"))
        if not techniques:
            untagged += 1
            continue
        if incident.get("mitre_techniques_source") == "ai":
            tagged_by_ai += 1
        for tid in techniques:
            counts[tid] += 1
            if tid not in last_seen or created_at > last_seen[tid]:
                last_seen[tid] = created_at
            categories.setdefault(tid, Counter())[str(incident.get("category") or "unknown")] += 1
            if len(samples.setdefault(tid, [])) < 3 and incident.get("id"):
                samples[tid].append(incident["id"])

    def describe(tid: str) -> dict:
        # The reference matrix is top-level: a sub-technique borrows its
        # parent's name and tactics, and says so.
        parent = parent_technique(tid)
        ref = by_id.get(tid) or by_id.get(parent, {})
        name = ref.get("name", "")
        if tid != parent and name:
            name = f"{name} (sub-técnica {tid[len(parent):]})"
        return {
            "technique_id": tid,
            "name": name,
            "tactics": list(ref.get("tactics", [])),
            "known": tid in by_id or parent in by_id,
        }

    def declares(plugin: dict, tid: str) -> bool:
        # A plugin that covers T1565 covers its sub-techniques too.
        return tid in plugin["techniques"] or parent_technique(tid) in plugin["techniques"]

    observed = []
    for tid, count in counts.most_common():
        covered_by = [p["id"] for p in plugins if p["enabled"] and declares(p, tid)]
        observed.append({
            **describe(tid),
            "count": count,
            "last_seen": last_seen[tid].isoformat(),
            "categories": dict(categories[tid].most_common(3)),
            "sample_incidents": samples.get(tid, []),
            "covered": bool(covered_by),
            "covered_by": covered_by,
            "candidates": [p["id"] for p in plugins if not p["enabled"] and declares(p, tid)],
        })
    gaps = [o for o in observed if not o["covered"]]
    seen_parents = {parent_technique(tid) for tid in counts}
    idle = [
        {**describe(tid), "covered_by": [p["id"] for p in plugins if p["enabled"] and tid in p["techniques"]]}
        for tid in sorted(covered - set(counts) - seen_parents)
    ]
    return {
        "days": days,
        "incidents_in_window": in_window,
        "incidents_untagged": untagged,
        "incidents_tagged_by_ai": tagged_by_ai,
        "observed": observed,
        "gaps": gaps,
        "idle_coverage": idle,
        "coverage": {"covered_count": coverage["covered_count"], "total": coverage["total"]},
        "plugins": plugins,
    }


def heuristic_recommendations(evidence: dict) -> list[dict]:
    """Gaps ranked by how often they were seen: the first is always high,
    then the top third high, the next third medium, the rest low."""
    gaps = evidence["gaps"]
    out = []
    for index, gap in enumerate(gaps):
        share = index / max(len(gaps), 1)
        priority = "alta" if share < 1 / 3 else "media" if share < 2 / 3 else "baja"
        if gap["candidates"]:
            how = "Habilitar y configurar: " + ", ".join(gap["candidates"]) + " (ya lo declara)."
        else:
            how = "Ningún plugin instalado declara esta técnica: hace falta un conector o una regla nueva."
        out.append({
            "technique_id": gap["technique_id"],
            "name": gap["name"],
            "tactics": gap["tactics"],
            "priority": priority,
            "why": f"Apareció en {gap['count']} incidente(s) en {evidence['days']} días y ningún plugin habilitado la cubre.",
            "how": how,
            "evidence": {"count": gap["count"], "last_seen": gap["last_seen"], "sample_incidents": gap["sample_incidents"]},
        })
    return out


def build_prompt(evidence: dict) -> str:
    allowed = sorted({o["technique_id"] for o in evidence["observed"]} | {i["technique_id"] for i in evidence["idle_coverage"]})
    facts = {
        "ventana_dias": evidence["days"],
        "incidentes_en_ventana": evidence["incidents_in_window"],
        "incidentes_sin_tecnica": evidence["incidents_untagged"],
        "observadas": [
            {k: o[k] for k in ("technique_id", "name", "tactics", "count", "last_seen", "categories", "covered", "covered_by", "candidates")}
            for o in evidence["observed"]
        ],
        "cubiertas_sin_incidentes": [{k: i[k] for k in ("technique_id", "name", "covered_by")} for i in evidence["idle_coverage"]],
        "plugins": evidence["plugins"],
        "cobertura": evidence["coverage"],
    }
    return (
        "Sos el analista senior de un SOC de nivel 1. Con los datos de abajo (y SOLO con ellos) recomendá qué técnicas "
        "de MITRE ATT&CK conviene priorizar en cobertura y respuesta. Técnicas permitidas en la respuesta: "
        + ", ".join(allowed)
        + ". No inventes técnicas ni plugins que no estén en los datos; si un dato falta, decilo.\n\n"
        "Reglas sobre plugins:\n"
        "- Un plugin cubre una técnica SOLO si la lista en su campo 'techniques'. Para cada técnica observada, "
        "'covered_by' son los plugins habilitados que la cubren y 'candidates' los deshabilitados que la cubrirían.\n"
        "- Si 'candidates' está vacío y 'covered' es false, decí que ningún plugin instalado la cubre y que hace falta "
        "una regla de detección en el SIEM o un conector nuevo. NO recomiendes habilitar otro plugin para esa técnica.\n"
        "- Un plugin con type ['action'] (por ejemplo notificaciones o firewall) responde a incidentes; no detecta ni "
        "cubre técnicas. Podés mencionarlo solo como respuesta, nunca como cobertura.\n"
        "- 'incidentes_sin_tecnica' alto significa que el SIEM no mapea MITRE en esas reglas: eso es un hallazgo en sí.\n\n"
        "Respondé ÚNICAMENTE con JSON válido, sin markdown, con esta forma:\n"
        '{"summary": "2-4 frases en español sobre el estado de cobertura y el principal riesgo",\n'
        ' "recommendations": [{"technique_id": "T....", "priority": "alta|media|baja", '
        '"why": "por qué, citando conteos", "how": "qué plugin habilitar/configurar o qué regla/conector falta"}],\n'
        ' "next_steps": ["acción concreta", "..."]}\n\n'
        "Datos:\n" + json.dumps(facts, ensure_ascii=False, default=str)
    )


def _parse_llm_json(raw: str) -> dict | None:
    cleaned = raw.strip()
    for prefix in ("```json", "```"):
        if cleaned.startswith(prefix):
            cleaned = cleaned[len(prefix):]
    if cleaned.endswith("```"):
        cleaned = cleaned[:-3]
    try:
        data = json.loads(cleaned.strip())
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def _grounded_how(item_how: str, ref: dict, evidence: dict) -> tuple[str, bool]:
    """The model's 'how', unless it tells the operator to enable/configure a
    plugin that does not declare this technique: then the deterministic
    text (what the evidence actually supports) replaces it."""
    allowed = set(ref.get("covered_by", [])) | set(ref.get("candidates", []))
    mentioned = {p["id"] for p in evidence["plugins"] if p["id"].lower() in item_how.lower()}
    if mentioned - allowed:
        if ref.get("candidates"):
            return "Habilitar y configurar: " + ", ".join(ref["candidates"]) + " (ya declara esta técnica).", True
        if ref.get("covered_by"):
            return "Ya la cubre: " + ", ".join(ref["covered_by"]) + ".", True
        return "Ningún plugin instalado declara esta técnica: hace falta una regla de detección en el SIEM o un conector nuevo.", True
    return item_how, False


def llm_recommendations(data: dict, evidence: dict) -> tuple[list[dict], list[str]]:
    """Keep only what the evidence supports: ids the SOC saw or covers, and a
    'how' that names only plugins that declare the technique."""
    known = {o["technique_id"]: o for o in evidence["observed"]}
    known.update({i["technique_id"]: i for i in evidence["idle_coverage"]})
    out, dropped = [], []
    for item in data.get("recommendations") or []:
        if not isinstance(item, dict):
            continue
        tid = str(item.get("technique_id") or "").strip().upper()
        ref = known.get(tid)
        if ref is None:
            dropped.append(tid or "?")
            continue
        priority = str(item.get("priority") or "media").lower()
        how, adjusted = _grounded_how(str(item.get("how") or ""), ref, evidence)
        out.append({
            "technique_id": tid,
            "name": ref.get("name", ""),
            "tactics": ref.get("tactics", []),
            "priority": priority if priority in PRIORITIES else "media",
            "why": str(item.get("why") or ""),
            "how": how,
            "how_adjusted": adjusted,
            "evidence": {
                "count": ref.get("count", 0),
                "last_seen": ref.get("last_seen"),
                "sample_incidents": ref.get("sample_incidents", []),
            },
        })
    return out, dropped


async def advise(evidence: dict, config_service: Any) -> dict:
    """Evidence + a recommendation: from the model when one is configured,
    from the ranking rule otherwise. ``mode`` always says which."""
    base = {**evidence, "generated_at": datetime.now(UTC).isoformat()}
    cfg = await llm_settings.effective_config(config_service)
    state = llm_settings.describe(cfg)
    if not state["configured"]:
        return {**base, "mode": "heuristic", "notice": NOTICE_HEURISTIC, "summary": None,
                "recommendations": heuristic_recommendations(evidence), "next_steps": []}
    client = llm_settings.build_client(cfg)
    try:
        raw = await client.generate_strict(build_prompt(evidence))
        data = _parse_llm_json(raw or "")
        if data is None:
            raise ValueError("la respuesta del modelo no es JSON")
    except Exception as exc:  # noqa: BLE001 - say what happened, fall back
        logger.warning("mitre_advisor_llm_failed", provider=state["provider"], error=str(exc))
        return {**base, "mode": "heuristic",
                "notice": f"La IA ({state['provider']}, {state['model']}) no respondió: {type(exc).__name__}: {exc}. "
                          "Se muestra la recomendación por reglas.",
                "summary": None, "recommendations": heuristic_recommendations(evidence), "next_steps": []}
    recommendations, dropped = llm_recommendations(data, evidence)
    if dropped:
        logger.info("mitre_advisor_dropped_unknown_techniques", dropped=dropped)
    return {
        **base,
        "mode": "llm",
        "provider": state["provider"],
        "model": state["model"],
        "notice": None,
        "summary": str(data.get("summary") or ""),
        "recommendations": recommendations,
        "next_steps": [str(s) for s in (data.get("next_steps") or []) if s],
    }


# ---------------------------------------------------------------------------
# Backfill: tag the incidents that arrived without techniques, in batches.
# The narrator tags new incidents as they flow; this is for the backlog.
# One short tagging-only prompt per incident (not a re-narration), a few at a
# time, written back with the incident's remaining lifetime and the 'ai'
# provenance. Admin only (every POST outside /incidents/ already is).
# ---------------------------------------------------------------------------

BACKFILL_MAX_LIMIT = 100
BACKFILL_CONCURRENCY = 5


def build_tag_prompt(incident: dict) -> str:
    description = str(incident.get("description") or "")[:1500]
    facts = {
        "title": incident.get("title"),
        "category": incident.get("category"),
        "priority": incident.get("priority"),
        "rule_id": incident.get("rule_id"),
        "source_host": incident.get("agent_name"),
        "source_ip": incident.get("source_ip"),
        "user": incident.get("user"),
        "description": description,
    }
    return (
        "Sos analista de un SOC. Asigná a este incidente las técnicas de MITRE ATT&CK Enterprise que la evidencia "
        "soporte: solo ids (por ejemplo T1110 o T1110.001), como máximo 3, de lo más específico a lo más general. "
        "Si la evidencia no alcanza para afirmar una técnica, devolvé la lista vacía: no adivines.\n"
        'Respondé ÚNICAMENTE con JSON: {"mitre_techniques": ["T...."]}\n\n'
        "Incidente:\n" + json.dumps(facts, ensure_ascii=False, default=str)
    )


async def tag_incident(client: Any, incident: dict) -> list[str]:
    raw = await client.generate_strict(build_tag_prompt(incident))
    data = _parse_llm_json(raw or "") or {}
    proposed = normalize_technique_ids(data.get("mitre_techniques"))
    return [t for t in proposed if is_known_technique(t)][:3]


def _remaining_ttl(incident: dict) -> int:
    created_at = _parse_iso(incident.get("created_at"))
    if created_at is None:
        return TTL_INCIDENT
    elapsed = int((datetime.now(UTC) - created_at).total_seconds())
    return max(60, TTL_INCIDENT - elapsed)


@router.post("/mitre/backfill")
async def mitre_backfill(
    request: Request, days: int = 30, limit: int = 50, dry_run: bool = False,
    force: bool = False, before: str | None = None,
) -> dict:
    """Tag the untagged incidents of the window, *limit* at a time.

    Events of the same kind (same fingerprint) are asked about ONCE and share
    the answer, which is also cached for the narrator. ``force`` re-evaluates
    incidents the model already answered with "no evidence", but only those
    checked BEFORE the ``before`` timestamp (ISO 8601, required with force):
    a caller looping over batches passes the same ``before`` every time, so
    an incident re-checked in batch 1 is never picked again in batch 2.
    """
    days = max(1, min(days, MAX_DAYS))
    limit = max(1, min(limit, BACKFILL_MAX_LIMIT))
    cutoff: datetime | None = None
    if force:
        # A "+00:00" offset arrives as a space when the caller did not
        # URL-encode it; that is still the timestamp they meant.
        cutoff = _parse_iso((before or "").strip().replace(" ", "+"))
        if cutoff is None:
            raise HTTPException(
                status_code=400,
                detail="force=1 requiere before=<ISO 8601>: se re-evalúan solo los incidentes revisados antes de esa hora "
                       "(pasá la misma en cada tanda para no pagar dos veces por el mismo incidente).",
            )
    redis_client = request.app.state.redis_client
    cfg = await llm_settings.effective_config(request.app.state.config_service)
    state = llm_settings.describe(cfg)
    if not state["configured"]:
        raise HTTPException(status_code=409, detail="No hay IA configurada (Configuración → Análisis con IA); sin modelo no se etiqueta nada.")

    since_date = (datetime.now(UTC) - timedelta(days=days - 1)).date()
    pending = []
    for incident in await fetch_all_incidents(redis_client):
        created_at = _parse_iso(incident.get("created_at"))
        if created_at is None or created_at.date() < since_date or not incident.get("id"):
            continue
        ai_tagged = incident.get("mitre_techniques_source") == "ai"
        if normalize_technique_ids(incident.get("mitre_techniques")) and not (ai_tagged and cutoff is not None):
            continue   # the source's own mapping is never revisited
        if ai_tagged:
            # Already asked (tagged or "no evidence"): do not pay twice,
            # unless forced AND the check predates the caller's cutoff --
            # then the whole kind of event gets one fresh answer.
            checked_at = _parse_iso(incident.get("mitre_ai_checked_at") or "") or datetime.min.replace(tzinfo=UTC)
            if cutoff is None or checked_at >= cutoff:
                continue
        pending.append((created_at, incident))
    pending.sort(key=lambda pair: pair[0], reverse=True)
    batch = [incident for _, incident in pending[:limit]]

    # One question per distinct event, not per incident.
    groups: dict[str, list[dict]] = {}
    for incident in batch:
        groups.setdefault(incident_fingerprint(incident), []).append(incident)

    client = llm_settings.build_client(cfg)
    client.temperature = 0.0   # classification, not prose: as deterministic as the model allows
    semaphore = asyncio.Semaphore(BACKFILL_CONCURRENCY)
    results: list[dict] = []
    llm_calls = 0
    cache_hits = 0

    async def answer_for(fingerprint: str, sample: dict) -> list[str]:
        nonlocal llm_calls, cache_hits
        key = AI_TAG_CACHE_KEY.format(fingerprint=fingerprint)
        cached = await redis_client.get_json(key)
        if isinstance(cached, dict) and "techniques" in cached:
            # A forced run ignores answers older than its cutoff, but reuses
            # the one it gave itself in an earlier batch: one question per
            # kind of event per run, whatever the batch size.
            answered_at = _parse_iso(cached.get("at") or "")
            if cutoff is None or (answered_at is not None and answered_at >= cutoff):
                cache_hits += 1
                return normalize_technique_ids(cached.get("techniques"))
        async with semaphore:
            llm_calls += 1
            techniques = await tag_incident(client, sample)
        if not dry_run:
            await redis_client.set_json(
                key, {"techniques": techniques, "model": state["model"], "at": datetime.now(UTC).isoformat(), "by": "backfill"},
                ttl=AI_TAG_CACHE_TTL,
            )
        return techniques

    async def process_group(fingerprint: str, members: list[dict]) -> None:
        try:
            techniques = await answer_for(fingerprint, members[0])
        except Exception as exc:  # noqa: BLE001 - report, keep going
            for incident in members:
                results.append({"id": incident["id"], "status": "failed", "detail": f"{type(exc).__name__}: {exc}"})
            return
        status = "tagged" if techniques else "left_untagged"
        for incident in members:
            if not dry_run:
                # Written back with the 'ai' provenance even when empty, so
                # the next batch does not ask about the same incident again.
                incident["mitre_techniques"] = list(techniques)
                incident["mitre_techniques_source"] = "ai"
                incident["mitre_ai_checked_at"] = datetime.now(UTC).isoformat()
                await redis_client.set_json(f"incident:{incident['id']}", incident, ttl=_remaining_ttl(incident))
            results.append({"id": incident["id"], "status": status, "techniques": list(techniques)})

    await asyncio.gather(*(process_group(fp, members) for fp, members in groups.items()))
    counts = Counter(r["status"] for r in results)
    logger.info("mitre_backfill_batch", processed=len(results), groups=len(groups), llm_calls=llm_calls,
                cache_hits=cache_hits, dry_run=dry_run, **dict(counts))
    return {
        "days": days,
        "dry_run": dry_run,
        "force": force,
        "provider": state["provider"],
        "model": state["model"],
        "pending_before": len(pending),
        "processed": len(results),
        "distinct_events": len(groups),
        "llm_calls": llm_calls,
        "cache_hits": cache_hits,
        "tagged": counts.get("tagged", 0),
        "left_untagged": counts.get("left_untagged", 0),
        "failed": counts.get("failed", 0),
        "remaining": max(0, len(pending) - len(batch)) + (counts.get("failed", 0) if not dry_run else len(batch)),
        "results": sorted(results, key=lambda r: r["id"]),
    }


@router.get("/mitre/advisor")
async def mitre_advisor(request: Request, days: int = 30, refresh: bool = False) -> dict:
    days = max(1, min(days, MAX_DAYS))
    redis_client = request.app.state.redis_client
    key = CACHE_KEY.format(days=days)
    if not refresh:
        cached = await redis_client.get_json(key)
        if cached:
            return {**cached, "cached": True}
    evidence = await mitre_evidence(
        request.app.state.plugin_registry, request.app.state.config_service, redis_client, days
    )
    result = await advise(evidence, request.app.state.config_service)
    await redis_client.set_json(key, result, ttl=CACHE_TTL)
    return {**result, "cached": False}
