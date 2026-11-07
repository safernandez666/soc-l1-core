"""Narrator LLM settings: the schema the UI renders, the precedence
(operator-stored > environment > default), the client built from them and
a connectivity probe.

Shared by the API (``api/settings.py``: GET/POST ``/settings/llm``) and the
narrator agent, which re-reads the stored settings before each incident so
a key saved from the UI applies to the next incident with no restart.

Provider ids are the transport families ``core.llm_client.LLMClient`` speaks
(an OpenAI-compatible endpoint covers any gateway that mimics that API);
nothing here is specific to a customer.
"""

from __future__ import annotations

import os
import time
from typing import Any

from core.llm_client import LLMClient

LLM_SETTINGS_KEY = "llm_settings"   # runtime_config row: {"settings": {...}}
PROVIDER_NONE = "none"
SECRET_MASK = "********"

LLM_PROVIDERS: list[dict] = [
    {"id": PROVIDER_NONE, "label": "Sin IA", "fields": [],
     "help": "La narrativa es una línea de resumen y el plan de acción sale del planificador por reglas."},
    {"id": "openai", "label": "OpenAI o compatible",
     "fields": ["llm_openai_api_key", "llm_openai_model", "llm_openai_base_url"],
     "help": "Cualquier endpoint que hable la API de OpenAI (OpenAI, Azure OpenAI, un gateway interno, vLLM...). Cambiá la URL base si no es api.openai.com."},
    {"id": "anthropic", "label": "Anthropic",
     "fields": ["llm_anthropic_api_key", "llm_anthropic_model"],
     "help": "API de Anthropic directa."},
    {"id": "openrouter", "label": "OpenRouter",
     "fields": ["llm_openrouter_api_key", "llm_openrouter_model"],
     "help": "Un proveedor, muchos modelos: el modelo se escribe como vendor/modelo."},
    {"id": "ollama", "label": "Ollama (local)",
     "fields": ["llm_ollama_url", "llm_ollama_model"],
     "help": "Modelo en un host propio, sin clave: la URL tiene que ser alcanzable desde el contenedor de agentes."},
]
PROVIDER_IDS = tuple(p["id"] for p in LLM_PROVIDERS)

LLM_SETTINGS_SCHEMA: list[dict] = [
    {"key": "llm_provider", "env": "LLM_PROVIDER", "default": PROVIDER_NONE, "group": "general",
     "description": "none, openai, anthropic, openrouter u ollama."},
    {"key": "llm_openai_api_key", "env": "LLM_OPENAI_API_KEY", "default": "", "secret": True, "group": "openai",
     "description": "Clave de API (Bearer)."},
    {"key": "llm_openai_model", "env": "LLM_OPENAI_MODEL", "default": "gpt-4o", "group": "openai",
     "description": "Nombre del modelo."},
    {"key": "llm_openai_base_url", "env": "LLM_OPENAI_BASE_URL", "default": "https://api.openai.com/v1", "group": "openai",
     "description": "URL base de la API; cambiarla para un gateway compatible."},
    {"key": "llm_anthropic_api_key", "env": "LLM_ANTHROPIC_API_KEY", "default": "", "secret": True, "group": "anthropic",
     "description": "Clave de API."},
    {"key": "llm_anthropic_model", "env": "LLM_ANTHROPIC_MODEL", "default": "claude-sonnet-4-20250514", "group": "anthropic",
     "description": "Nombre del modelo."},
    {"key": "llm_openrouter_api_key", "env": "LLM_OPENROUTER_API_KEY", "default": "", "secret": True, "group": "openrouter",
     "description": "Clave de API."},
    {"key": "llm_openrouter_model", "env": "LLM_OPENROUTER_MODEL", "default": "anthropic/claude-sonnet-4-20250514", "group": "openrouter",
     "description": "Modelo como vendor/modelo."},
    {"key": "llm_ollama_url", "env": "LLM_OLLAMA_URL", "default": "http://localhost:11434", "group": "ollama",
     "description": "URL del servidor Ollama."},
    {"key": "llm_ollama_model", "env": "LLM_OLLAMA_MODEL", "default": "llama3.2", "group": "ollama",
     "description": "Modelo ya descargado en ese servidor."},
    {"key": "llm_temperature", "env": "LLM_TEMPERATURE", "default": 0.3, "type": "float", "group": "tuning",
     "description": "Creatividad del modelo (0 = determinista)."},
    {"key": "llm_max_tokens", "env": "LLM_MAX_TOKENS", "default": 2000, "type": "integer", "group": "tuning",
     "description": "Largo máximo de la respuesta."},
    {"key": "llm_timeout", "env": "LLM_TIMEOUT", "default": 60, "type": "integer", "group": "tuning",
     "description": "Segundos de espera por respuesta antes de caer al planificador heurístico."},
]
SETTING_KEYS = tuple(s["key"] for s in LLM_SETTINGS_SCHEMA)
SECRET_KEYS = frozenset(s["key"] for s in LLM_SETTINGS_SCHEMA if s.get("secret"))
_SPEC = {s["key"]: s for s in LLM_SETTINGS_SCHEMA}


def _coerce(value: Any, typ: str | None) -> Any:
    if typ == "integer":
        return int(float(value))
    if typ == "float":
        return float(value)
    return str(value).strip()


def _unset(value: Any) -> bool:
    return value is None or (isinstance(value, str) and value.strip() in ("", SECRET_MASK))


def defaults() -> dict:
    return {s["key"]: s["default"] for s in LLM_SETTINGS_SCHEMA}


def merge_config(base: dict, override: dict | None) -> dict:
    """*override* on top of *base*, keeping *base* where the override is
    unset: blank, missing, or the mask the UI shows for a stored secret."""
    merged = dict(base)
    if not override:
        return merged
    for key in SETTING_KEYS:
        if key in override and not _unset(override[key]):
            try:
                merged[key] = _coerce(override[key], _SPEC[key].get("type"))
            except (TypeError, ValueError):
                continue   # a non-numeric "temperature": keep what we had
    return merged


def config_from_env(environ: dict | None = None) -> dict:
    """Defaults overlaid by the environment (blank = unset: compose exports
    every declared variable even when the operator left it empty)."""
    env = os.environ if environ is None else environ
    return merge_config(defaults(), {s["key"]: env.get(s["env"]) for s in LLM_SETTINGS_SCHEMA})


def config_from_agent_config(cfg: dict | None) -> dict:
    """Defaults overlaid by an agent's constructor ``config`` (the runner
    hands the agents the environment under the schema's keys)."""
    return merge_config(defaults(), {k: (cfg or {}).get(k) for k in SETTING_KEYS})


def redact_config(cfg: dict) -> dict:
    return {k: (SECRET_MASK if k in SECRET_KEYS and v else v) for k, v in cfg.items()}


def build_client(cfg: dict) -> LLMClient:
    c = merge_config(defaults(), cfg)
    return LLMClient(
        provider=c["llm_provider"],
        ollama_url=c["llm_ollama_url"],
        ollama_model=c["llm_ollama_model"],
        openai_api_key=c["llm_openai_api_key"],
        openai_model=c["llm_openai_model"],
        openai_base_url=c["llm_openai_base_url"],
        openrouter_api_key=c["llm_openrouter_api_key"],
        openrouter_model=c["llm_openrouter_model"],
        anthropic_api_key=c["llm_anthropic_api_key"],
        anthropic_model=c["llm_anthropic_model"],
        temperature=float(c["llm_temperature"]),
        max_tokens=int(c["llm_max_tokens"]),
        timeout=int(c["llm_timeout"]),
    )


def model_for(cfg: dict) -> str:
    cfg = merge_config(defaults(), cfg)
    provider = cfg["llm_provider"]
    return str(cfg.get(f"llm_{provider}_model", "")) if provider != PROVIDER_NONE else ""


def describe(cfg: dict) -> dict:
    """What the UI shows at a glance: provider, model, and whether the
    narrator would actually use a model with this configuration."""
    cfg = merge_config(defaults(), cfg)
    provider = cfg["llm_provider"]
    configured = provider != PROVIDER_NONE and provider in PROVIDER_IDS and build_client(cfg).is_configured
    return {
        "provider": provider,
        "model": model_for(cfg),
        "configured": configured,
        "mode": "llm" if configured else "heuristic",
    }


def settings_source(stored: dict, environ: dict | None = None) -> dict:
    """Per key: ``stored`` (saved from the UI), ``env`` (.env) or ``default``."""
    env = os.environ if environ is None else environ
    out = {}
    for spec in LLM_SETTINGS_SCHEMA:
        key = spec["key"]
        if key in stored and not _unset(stored[key]):
            out[key] = "stored"
        elif not _unset(env.get(spec["env"])):
            out[key] = "env"
        else:
            out[key] = "default"
    return out


async def probe(cfg: dict) -> dict:
    """Ask the configured model for a one-word answer and time it. Honest by
    construction: ``success`` is only true when a real answer came back."""
    cfg = merge_config(defaults(), cfg)
    provider = cfg["llm_provider"]
    model = model_for(cfg)
    if provider == PROVIDER_NONE:
        return {"success": True, "provider": provider, "model": "", "latency_ms": None,
                "detail": "IA desactivada: la narrativa y el plan salen del planificador heurístico."}
    if provider not in PROVIDER_IDS:
        return {"success": False, "provider": provider, "model": model, "latency_ms": None,
                "detail": f"Proveedor desconocido: {provider!r}. Opciones: {', '.join(PROVIDER_IDS)}."}
    client = build_client(cfg)
    if not client.is_configured:
        needs = "Faltan la URL o el modelo" if provider == "ollama" else "Falta la clave de API"
        return {"success": False, "provider": provider, "model": model, "latency_ms": None,
                "detail": f"{needs} para {provider}."}
    started = time.monotonic()
    try:
        answer = await client.generate_strict("Respondé únicamente con la palabra OK.")
    except Exception as exc:  # noqa: BLE001 - the reason is the point
        return {"success": False, "provider": provider, "model": model, "latency_ms": None,
                "detail": f"{provider} ({model}) no respondió: {type(exc).__name__}: {exc}"}
    latency = int((time.monotonic() - started) * 1000)
    if not (answer or "").strip():
        return {"success": False, "provider": provider, "model": model, "latency_ms": latency,
                "detail": f"{provider} ({model}) respondió vacío."}
    return {"success": True, "provider": provider, "model": model, "latency_ms": latency,
            "detail": f"{provider} ({model}) respondió en {latency} ms."}


async def stored_settings(config_service: Any) -> dict:
    if config_service is None:
        return {}
    stored = await config_service.get(LLM_SETTINGS_KEY, default={}) or {}
    return dict(stored.get("settings") or {}) if isinstance(stored, dict) else {}


async def effective_config(config_service: Any, base: dict | None = None) -> dict:
    """What the narrator uses: stored settings over *base* (env by default)."""
    return merge_config(base if base is not None else config_from_env(), await stored_settings(config_service))
