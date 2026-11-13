"""Quick wins -- "¿dónde mejorar?", a partir de las FUENTES que tenemos.

Mira el estado real de la plataforma (qué plugins/fuentes están habilitados,
qué acciones fallan, qué técnicas MITRE vimos sin poder responder, cómo está
el acceso y la IA) y produce una lista de mejoras concretas, cada una con su
impacto y a dónde ir a resolverla.

Dos capas, como el asesor MITRE:

- **Señales determinísticas** (``collect_signals``): se recalculan en CADA
  consulta, así que apenas sumás una fuente o armás un caso de uso las
  recomendaciones cambian solas. Son la verdad; la IA nunca inventa una.
- **Resumen con IA** (opcional): cuando hay un modelo configurado, redacta un
  resumen priorizado de esas señales. Se cachea por un HASH de las señales, de
  modo que mientras el estado no cambia se reusa, y cuando cambia se vuelve a
  correr. Sin modelo, ``mode`` queda en ``heuristic`` y se muestran igual,
  ordenadas por impacto.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import UTC, datetime
from typing import Any

import structlog
from fastapi import APIRouter, Request

from agents.plugin_lookup import resolve_action_providers
from api.incidents_store import fetch_all_incidents
from api.mitre import compute_mitre_coverage, _load_matrix
from api.plugin_state import is_plugin_enabled
from core import llm_settings

router = APIRouter()
logger = structlog.get_logger(__name__)

CACHE_KEY = "quickwins:summary:{digest}"
CACHE_TTL = 3600
NOTICE_HEURISTIC = (
    "Sin IA configurada: el resumen se arma por reglas. Las mejoras son igual de "
    "válidas; la IA sólo las prioriza y redacta."
)

_IMPACT_ORDER = {"high": 0, "medium": 1, "low": 2}
_IMPACT_LABEL = {"high": "Alto", "medium": "Medio", "low": "Bajo"}
_REPUTATION = {"abuseipdb", "virustotal", "greynoise", "otx"}
_DIRECTORY = {"ad", "entra"}


def _win(wid: str, title: str, detail: str, impact: str, area: str, link: str, link_label: str) -> dict:
    return {"id": wid, "title": title, "detail": detail, "impact": impact,
            "area": area, "link": link, "link_label": link_label}


def _suggest_plugin_for_technique(tactics: list[str]) -> str:
    """Sugiere qué tipo de plugin podría responder a una técnica según sus tácticas."""
    tactics_lower = [t.lower() for t in tactics]
    
    # Tácticas que típicamente requieren bloqueo de red/firewall
    if any(t in tactics_lower for t in ["command and control", "exfiltration", "initial access"]):
        return "Firewall, EDR o Wazuh active-response para bloquear IPs"
    
    # Tácticas de ejecución/persistencia -> aislamiento de host
    if any(t in tactics_lower for t in ["execution", "persistence", "lateral movement"]):
        return "EDR (CrowdStrike, SentinelOne) para aislar hosts"
    
    # Tácticas de credenciales/acceso -> identidad
    if any(t in tactics_lower for t in ["credential access", "privilege escalation"]):
        return "Active Directory o Entra ID para deshabilitar cuentas"
    
    # Tácticas de impacto/manipulación -> múltiples respuestas
    if any(t in tactics_lower for t in ["impact", "defense evasion"]):
        return "EDR + identidad para contener y revocar acceso"
    
    # Tácticas de recon/discovery -> enriquecimiento
    if any(t in tactics_lower for t in ["reconnaissance", "discovery"]):
        return "Enriquecimiento de reputación (AbuseIPDB, VirusTotal)"
    
    # Default genérico
    return "EDR o firewall según el tipo de respuesta necesaria"


async def collect_signals(request: Request) -> list[dict]:
    """The deterministic list of improvements, from the live platform state.
    Recomputed on every call so adding a source changes it immediately."""
    registry = request.app.state.plugin_registry
    config_service = request.app.state.config_service
    redis_client = request.app.state.redis_client

    enabled = {pid for pid in registry if await is_plugin_enabled(config_service, pid)}

    def category(pid: str) -> str:
        loaded = registry.get(pid)
        return (getattr(loaded.manifest, "category", "") or "") if loaded else ""

    enabled_reputation = {p for p in enabled if p in _REPUTATION}
    enabled_directory = {p for p in enabled if p in _DIRECTORY}

    wins: list[dict] = []

    # --- Fuentes de enriquecimiento ---------------------------------------
    if not enabled_reputation:
        wins.append(_win(
            "reputation", "Sin reputación de IPs",
            "Ningún enriquecedor de inteligencia de amenazas está habilitado, así que los incidentes no se cruzan contra IPs maliciosas conocidas ni se geolocalizan (el mapa de ataques queda vacío). Habilitá AbuseIPDB, VirusTotal, GreyNoise u OTX con su API key.",
            "medium", "Fuentes", "/static/marketplace.html", "Abrir Marketplace"))
    if not enabled_directory:
        wins.append(_win(
            "directory", "Sin fuente de identidad",
            "No hay un directorio habilitado (Active Directory o Entra ID), así que no se resuelve quién es el usuario del incidente (grupos, estado) ni se puede responder deshabilitando la cuenta. Habilitá AD o Entra ID.",
            "medium", "Fuentes", "/static/marketplace.html", "Abrir Marketplace"))

    # --- Notificaciones ----------------------------------------------------
    if "notify" not in enabled:
        wins.append(_win(
            "notify", "Las notificaciones no salen",
            "El plugin de notificaciones está apagado: los avisos de incidentes y los pedidos de aprobación no le llegan a nadie. Habilitalo y cargá un canal (correo, Slack, Teams o Telegram).",
            "high", "Respuesta", "/static/marketplace.html", "Abrir Marketplace"))

    # --- Aislamiento de host ----------------------------------------------
    providers = await resolve_action_providers(registry, config_service)
    if "isolate_host" not in providers:
        wins.append(_win(
            "isolate", "Aislar host sin proveedor",
            "No hay un plugin habilitado que pueda aislar un equipo. Habilitá el EDR del cliente o configurá el comando de active-response de Wazuh para poder contener un host comprometido.",
            "low", "Respuesta", "/static/marketplace.html", "Abrir Marketplace"))

    # --- Análisis con IA ---------------------------------------------------
    llm_cfg = await llm_settings.effective_config(config_service)
    if not llm_settings.describe(llm_cfg)["configured"]:
        wins.append(_win(
            "llm", "Análisis con IA apagado",
            "No hay un modelo configurado, así que el narrador trabaja por reglas: sin narrativa redactada, sin confianza estimada ni etiquetado MITRE automático. Cargá la clave del proveedor (OpenAI o un gateway compatible).",
            "high", "IA", "/static/ai.html", "Configurar IA"))

    # --- Acceso ------------------------------------------------------------
    auth_manager = getattr(request.app.state, "auth_manager", None)
    if auth_manager is not None and getattr(auth_manager, "mode", "basic") == "basic":
        wins.append(_win(
            "sso", "Acceso sin SSO",
            "La consola entra solo con la cuenta local. Para un cliente conviene el SSO por OpenID Connect (Entra ID u Okta): el IdP maneja el login, el reset y el 2FA, y cada quien entra con su perfil (admin/analyst/auditor).",
            "medium", "Acceso", "/static/auth.html", "Configurar acceso"))

    # --- Datos: técnicas observadas sin respuesta + acciones fallidas ------
    incidents = await fetch_all_incidents(redis_client)
    coverage = await compute_mitre_coverage(registry, config_service)
    covered = set(coverage.get("covered") or [])
    observed: dict[str, int] = {}
    failed_actions = 0
    for incident in incidents:
        for technique in incident.get("mitre_techniques") or []:
            observed[technique] = observed.get(technique, 0) + 1
        for action in incident.get("actions_executed") or []:
            if action.get("status") == "failed":
                failed_actions += 1
    uncovered = sorted((t for t in observed if t not in covered), key=lambda t: (-observed[t], t))
    if uncovered:
        matrix = _load_matrix()
        techniques_map = {t["id"]: t for t in matrix.get("techniques", [])}
        details = []
        for tech_id in uncovered[:10]:  # hasta 10 técnicas con detalle
            tech = techniques_map.get(tech_id, {})
            details.append({
                "id": tech_id,
                "name": tech.get("name", tech_id),
                "tactics": tech.get("tactics", []),
                "count": observed[tech_id],
                "suggestion": _suggest_plugin_for_technique(tech.get("tactics", []))
            })
        win = _win(
            "mitre-gap", "Técnicas vistas sin respuesta",
            f"Se observaron {len(uncovered)} técnica{'s' if len(uncovered) > 1 else ''} MITRE en incidentes reales sin respuesta configurada. Mostrando las {min(len(uncovered), 10)} más frecuentes.",
            "medium", "Cobertura", "/static/mitre.html", "Ver matriz MITRE")
        win["details"] = details  # campo extra con la lista expandible
        win["details_total"] = len(uncovered)  # total real, puede ser > len(details)
        wins.append(win)
    if failed_actions:
        wins.append(_win(
            "failed-actions", "Acciones que fallaron",
            f"{failed_actions} acción(es) de respuesta fallaron recientemente. Suele ser una fuente sin configurar (por ejemplo notify sin canal, o un firewall/EDR sin credenciales). Revisá el detalle de los incidentes afectados.",
            "medium", "Respuesta", "/static/incidents.html", "Ver incidentes"))

    wins.sort(key=lambda w: (_IMPACT_ORDER.get(w["impact"], 1), w["id"]))
    return wins


def _digest(wins: list[dict]) -> str:
    payload = json.dumps([[w["id"], w["impact"]] for w in wins], sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()[:16]


def _build_prompt(wins: list[dict]) -> str:
    items = "\n".join(f"- [{w['impact']}] {w['id']}: {w['title']} — {w['detail']}" for w in wins)
    return (
        "Sos el asesor de un SOC. A partir de estas mejoras ya detectadas por reglas "
        "(no inventes otras, no omitas ninguna), escribí un resumen de 1 o 2 frases en "
        "castellano rioplatense que le diga al operador por dónde empezar y por qué, "
        "priorizando impacto. Devolvé SOLO JSON: {\"summary\": \"...\"}.\n\n"
        f"Mejoras:\n{items}"
    )


def _extract_summary(raw: str) -> str:
    """The model's summary, tolerant of ```json fences or a bare sentence.
    Tries the ``{"summary": ...}`` JSON first; if the model answered in plain
    prose, uses that. Empty on nothing usable."""
    text = raw.strip()
    match = re.search(r"\{.*\}", text, re.DOTALL)
    if match:
        try:
            value = json.loads(match.group(0)).get("summary")
            if value:
                return str(value).strip()
        except Exception:  # noqa: BLE001 - fall through to the plain-text path
            pass
    # Not JSON: strip any code fence and use the prose as the summary.
    plain = re.sub(r"^```[a-zA-Z]*|```$", "", text).strip()
    return plain[:500]


def _heuristic_summary(wins: list[dict]) -> str:
    if not wins:
        return "No hay mejoras pendientes: las fuentes y la respuesta están configuradas."
    highs = [w for w in wins if w["impact"] == "high"]
    if highs:
        return f"{len(wins)} mejora(s) detectada(s). Empezá por las de impacto alto: {', '.join(w['title'] for w in highs)}."
    return f"{len(wins)} mejora(s) detectada(s), ordenadas por impacto."


async def _summarize(wins: list[dict], config_service: Any, redis_client: Any) -> dict:
    base_heuristic = {"mode": "heuristic", "summary": _heuristic_summary(wins), "notice": NOTICE_HEURISTIC}
    cfg = await llm_settings.effective_config(config_service)
    state = llm_settings.describe(cfg)
    if not wins or not state["configured"]:
        return base_heuristic

    digest = _digest(wins)
    cache_key = CACHE_KEY.format(digest=digest)
    cached = await redis_client.get_json(cache_key)
    if cached:
        return {**cached, "cached": True}

    client = llm_settings.build_client(cfg)
    try:
        raw = await client.generate_strict(_build_prompt(wins))
        summary = _extract_summary(raw or "")
        if not summary:
            raise ValueError("resumen vacío")
    except Exception as exc:  # noqa: BLE001 - fall back, say what happened
        logger.warning("quick_wins_llm_failed", provider=state["provider"], error=str(exc))
        return {**base_heuristic,
                "notice": f"La IA ({state['provider']}) no respondió ({type(exc).__name__}); se muestra el resumen por reglas."}

    result = {"mode": "llm", "provider": state["provider"], "model": state["model"], "summary": summary, "notice": None}
    await redis_client.set_json(cache_key, result, ttl=CACHE_TTL)
    return {**result, "cached": False}


@router.get("/quick-wins")
async def quick_wins(request: Request) -> dict:
    """Mejoras priorizadas a partir de las fuentes y datos actuales. Las
    señales se recalculan siempre; el resumen con IA se cachea por el estado."""
    wins = await collect_signals(request)
    summary = await _summarize(wins, request.app.state.config_service, request.app.state.redis_client)
    return {"generated_at": datetime.now(UTC).isoformat(), "count": len(wins), "wins": wins, **summary}
