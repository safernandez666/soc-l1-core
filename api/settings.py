"""Platform settings configurable from the UI -- today, authentication.

``GET /settings/auth``        the effective configuration (secrets masked),
                              the field schema the UI renders, the provider
                              presets and the three profiles.
``POST /settings/auth/test``  try a candidate configuration without saving:
                              OIDC discovery + mapping check, or LDAP service
                              bind + (optionally) a full login for one user
                              reporting the profile they would get.
``POST /settings/auth``       save a candidate: validated, TESTED, and only
                              then stored (``runtime_config`` key
                              ``auth_settings``) and applied live by swapping
                              ``app.state.auth_manager`` -- no restart.

Precedence is the platform's usual one: operator-stored settings over the
environment (``core.auth.config_from_env``), applied at startup too
(``load_auth_manager``). Two guarantees so a settings change can never lock
the operator out: a configuration whose test fails is refused, and the local
account keeps working in every mode (``core/auth.py``, break-glass).
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from api.oidc_presets import apply_preset, providers_for_ui
from core.auth import (
    AUTH_SETTINGS_SCHEMA,
    MODE_LDAP,
    MODE_OIDC,
    MODES,
    ROLE_HELP,
    ROLE_LABELS,
    ROLES,
    AuthManager,
    config_from_env,
    merge_config,
    redact_config,
)
from api.plugin_state import AUTH_SETTINGS_KEY, LLM_SETTINGS_KEY
from core import llm_settings

router = APIRouter()


async def stored_auth_settings(config_service: Any) -> dict:
    stored = await config_service.get(AUTH_SETTINGS_KEY, default={}) or {}
    return dict(stored.get("settings") or {}) if isinstance(stored, dict) else {}


async def load_auth_manager(config_service: Any, directory_factory: Any = None) -> AuthManager:
    """The manager a running deployment should use: env + stored settings."""
    stored = await stored_auth_settings(config_service)
    return AuthManager(apply_preset(merge_config(config_from_env(), stored)), directory_factory=directory_factory)


def _candidate(request: Request, body: dict) -> tuple[dict, AuthManager]:
    """A manager built from env + stored + *body* (the form's values)."""
    current: AuthManager = request.app.state.auth_manager
    # The running manager's config already is env + stored settings (or
    # whatever create_app was handed); the form's values go on top of it.
    merged = apply_preset(merge_config(current.config, body))
    if merged.get("auth_mode") not in MODES:
        raise HTTPException(status_code=400, detail=f"auth_mode debe ser uno de {', '.join(MODES)}")
    return merged, AuthManager(merged, directory_factory=current._directory_factory)


async def _probe(manager: AuthManager, body: dict) -> dict:
    if manager.mode == MODE_OIDC:
        return await manager.oidc_probe()
    if manager.mode == MODE_LDAP:
        return await manager.ldap_probe(str(body.get("test_username") or ""), str(body.get("test_password") or ""))
    if manager.basic_configured:
        return {"success": True, "detail": f"usuario local '{manager.basic_user}' configurado"}
    return {"success": False, "detail": "Faltan usuario y contraseña locales."}


@router.get("/settings/auth")
async def get_auth_settings(request: Request) -> dict:
    manager: AuthManager = request.app.state.auth_manager
    return {
        "config": redact_config(manager.config),
        "mode": manager.mode,
        "enabled": manager.is_enabled,
        "basic_break_glass": manager.basic_configured,
        "schema": AUTH_SETTINGS_SCHEMA,
        "providers": providers_for_ui(),
        "roles": [{"id": r, "label": ROLE_LABELS[r], "help": ROLE_HELP[r]} for r in ROLES],
    }


async def _body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - garbled/empty body
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Body must be a JSON object of settings")
    return body


@router.post("/settings/auth/test")
async def test_auth_settings(request: Request) -> dict:
    body = await _body(request)
    _, manager = _candidate(request, body)
    result = await _probe(manager, body)
    return {"mode": manager.mode, **result}


@router.post("/settings/auth")
async def save_auth_settings(request: Request) -> dict:
    body = await _body(request)
    body.pop("test_username", None)
    body.pop("test_password", None)
    merged, manager = _candidate(request, body)
    result = await _probe(manager, body)
    if not result.get("success"):
        raise HTTPException(status_code=409, detail=f"No se guardó: la prueba falló -- {result.get('detail')}")
    # Discovery may have resolved the endpoints: persist them so the login
    # flow needs no network round-trip and keeps working if the issuer's
    # discovery document is briefly unavailable.
    for key, value in (result.get("resolved") or {}).items():
        body[key] = value
        merged[key] = value
    if not manager.basic_configured:
        logger_warning = "Sin usuario local configurado no hay cuenta de emergencia: si el proveedor falla, nadie entra."
    else:
        logger_warning = None

    stored = await stored_auth_settings(request.app.state.config_service)
    stored.update({k: v for k, v in body.items() if k in {s["key"] for s in AUTH_SETTINGS_SCHEMA}})
    await request.app.state.config_service.set(AUTH_SETTINGS_KEY, {"settings": stored})
    request.app.state.auth_settings = stored
    request.app.state.auth_manager = AuthManager(merged, directory_factory=manager._directory_factory)
    return {
        "saved": True,
        "mode": manager.mode,
        "detail": result.get("detail"),
        "warning": logger_warning,
        "config": redact_config(merged),
    }


# ---------------------------------------------------------------------------
# Narrator LLM (analysis with AI): GET /settings/llm, POST /settings/llm/test,
# POST /settings/llm. Same contract as auth: env is the base, what the
# operator saves goes on top, a configuration that fails its probe is never
# saved, secrets are masked on the way out and a masked value on the way in
# means "keep the stored one".
# ---------------------------------------------------------------------------


async def _llm_effective(request: Request) -> tuple[dict, dict]:
    stored = await llm_settings.stored_settings(request.app.state.config_service)
    return llm_settings.merge_config(llm_settings.config_from_env(), stored), stored


@router.get("/settings/llm")
async def get_llm_settings(request: Request) -> dict:
    cfg, stored = await _llm_effective(request)
    return {
        "config": llm_settings.redact_config(cfg),
        **llm_settings.describe(cfg),
        "source": llm_settings.settings_source(stored),
        "schema": llm_settings.LLM_SETTINGS_SCHEMA,
        "providers": llm_settings.LLM_PROVIDERS,
    }


@router.post("/settings/llm/test")
async def test_llm_settings(request: Request) -> dict:
    body = await _body(request)
    cfg, _ = await _llm_effective(request)
    candidate = llm_settings.merge_config(cfg, body)
    return await llm_settings.probe(candidate)


@router.post("/settings/llm")
async def save_llm_settings(request: Request) -> dict:
    body = await _body(request)
    cfg, stored = await _llm_effective(request)
    candidate = llm_settings.merge_config(cfg, body)
    if candidate["llm_provider"] not in llm_settings.PROVIDER_IDS:
        raise HTTPException(status_code=400, detail=f"llm_provider debe ser uno de {', '.join(llm_settings.PROVIDER_IDS)}")
    result = await llm_settings.probe(candidate)
    if not result.get("success"):
        raise HTTPException(status_code=409, detail=f"No se guardó: la prueba falló -- {result.get('detail')}")
    for key in llm_settings.SETTING_KEYS:
        if key in body and not llm_settings._unset(body[key]):
            stored[key] = candidate[key]
    user = getattr(request.state, "user", None) or {}
    await request.app.state.config_service.set(
        LLM_SETTINGS_KEY, {"settings": stored}, updated_by=str(user.get("username") or "ui")
    )
    return {
        "saved": True,
        **result,
        "mode": llm_settings.describe(candidate)["mode"],
        "config": llm_settings.redact_config(candidate),
        "applies": "El narrador usa esta configuración desde el próximo incidente; no hace falta reiniciar.",
    }
