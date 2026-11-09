"""Named entity lists and risk-score adjustments, configured from the UI.

``/lists``              CRUD for the named lists (``core.entity_lists``).
``/lists/{id}/sync``    refresh a dynamic list from its directory group.
``/risk-adjustments``   CRUD for the scorer's +/- context rules.

Both live in ``runtime_config`` (reserved keys), read live by the triage
scorer, so a change applies to the next incident with no restart.
"""

from __future__ import annotations

import asyncio
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from agents.plugin_lookup import apply_config
from api.plugin_state import effective_config
from core import correlation_settings, entity_lists, risk_adjustments, scoring_settings

router = APIRouter()


def _config_service(request: Request):
    return request.app.state.config_service


def _registry(request: Request) -> dict:
    return request.app.state.plugin_registry


# --------------------------------------------------------------------------- #
# Entity lists
# --------------------------------------------------------------------------- #
def _list_summary(lst: dict) -> dict:
    return {
        "id": lst.get("id"),
        "name": lst.get("name"),
        "kind": lst.get("kind"),
        "source": lst.get("source"),
        "description": lst.get("description", ""),
        "count": len(lst.get("entries") or []),
        "dynamic": lst.get("dynamic"),
        "synced_at": lst.get("synced_at"),
        "sync_error": lst.get("sync_error"),
    }


@router.get("/lists")
async def list_lists(request: Request) -> list[dict]:
    lists = await entity_lists.load_lists(_config_service(request))
    return [_list_summary(lst) for lst in sorted(lists.values(), key=lambda x: x.get("name", ""))]


@router.get("/lists/{list_id}")
async def get_list(list_id: str, request: Request) -> dict:
    lists = await entity_lists.load_lists(_config_service(request))
    if list_id not in lists:
        raise HTTPException(status_code=404, detail="Lista no encontrada")
    return lists[list_id]


async def _body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="El cuerpo debe ser un objeto JSON")
    return body


@router.post("/lists")
async def save_list(request: Request) -> dict:
    body = await _body(request)
    config_service = _config_service(request)
    lists = await entity_lists.load_lists(config_service)
    existing = lists.get(body.get("id")) if body.get("id") else None
    try:
        lst = entity_lists.normalize_list(body, existing=existing)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    # A dynamic list is synced right after creation so it is never empty-looking.
    if lst["source"] == entity_lists.SOURCE_DYNAMIC and existing is None:
        lst = await _sync(request, lst)
    lists[lst["id"]] = lst
    await entity_lists.save_lists(config_service, lists, updated_by=_user(request))
    return lst


@router.delete("/lists/{list_id}")
async def delete_list(list_id: str, request: Request) -> dict:
    config_service = _config_service(request)
    lists = await entity_lists.load_lists(config_service)
    if list_id not in lists:
        raise HTTPException(status_code=404, detail="Lista no encontrada")
    lists.pop(list_id, None)
    await entity_lists.save_lists(config_service, lists, updated_by=_user(request))
    return {"id": list_id, "deleted": True}


@router.post("/lists/{list_id}/sync")
async def sync_list(list_id: str, request: Request) -> dict:
    config_service = _config_service(request)
    lists = await entity_lists.load_lists(config_service)
    lst = lists.get(list_id)
    if lst is None:
        raise HTTPException(status_code=404, detail="Lista no encontrada")
    if lst.get("source") != entity_lists.SOURCE_DYNAMIC:
        raise HTTPException(status_code=400, detail="Solo las listas dinámicas se sincronizan")
    lst = await _sync(request, lst)
    lists[list_id] = lst
    await entity_lists.save_lists(config_service, lists, updated_by=_user(request))
    return _list_summary(lst)


async def _sync(request: Request, lst: dict) -> dict:
    """Refresh a dynamic list's members from its directory plugin's group."""
    dyn = lst.get("dynamic") or {}
    plugin_id = dyn.get("plugin")
    group = dyn.get("group")
    registry = _registry(request)
    loaded = registry.get(plugin_id)
    if loaded is None or not hasattr(loaded.module, "enricher"):
        return entity_lists.apply_sync_result(lst, [], f"El plugin '{plugin_id}' no está disponible")
    enricher = loaded.module.enricher
    if not hasattr(enricher, "list_members"):
        return entity_lists.apply_sync_result(lst, [], f"El plugin '{plugin_id}' no soporta listas dinámicas")
    cfg = await effective_config(_config_service(request), plugin_id, loaded.manifest.config_schema)
    apply_config(enricher, cfg)
    try:
        members = await asyncio.to_thread(enricher.list_members, group)
    except Exception as exc:  # noqa: BLE001 - record the reason, don't 500
        return entity_lists.apply_sync_result(lst, [], f"{type(exc).__name__}: {exc}")
    return entity_lists.apply_sync_result(lst, members, None)


# --------------------------------------------------------------------------- #
# Risk-score adjustments
# --------------------------------------------------------------------------- #
@router.get("/risk-adjustments")
async def list_adjustments(request: Request) -> list[dict]:
    return await risk_adjustments.load_adjustments(_config_service(request))


@router.post("/risk-adjustments")
async def save_adjustment(request: Request) -> dict:
    body = await _body(request)
    config_service = _config_service(request)
    rules = await risk_adjustments.load_adjustments(config_service)
    by_id = {r.get("id"): r for r in rules}
    existing = by_id.get(body.get("id")) if body.get("id") else None
    try:
        rule = risk_adjustments.normalize_adjustment(body, existing=existing)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    by_id[rule["id"]] = rule
    await config_service.set(
        risk_adjustments.RISK_ADJUSTMENTS_KEY, list(by_id.values()), updated_by=_user(request)
    )
    return rule


@router.delete("/risk-adjustments/{rule_id}")
async def delete_adjustment(rule_id: str, request: Request) -> dict:
    config_service = _config_service(request)
    rules = [r for r in await risk_adjustments.load_adjustments(config_service) if r.get("id") != rule_id]
    await config_service.set(risk_adjustments.RISK_ADJUSTMENTS_KEY, rules, updated_by=_user(request))
    return {"id": rule_id, "deleted": True}


# --------------------------------------------------------------------------- #
# Scoring settings (business-hours window, timezone, off-hours weight)
# --------------------------------------------------------------------------- #
@router.get("/scoring-settings")
async def get_scoring_settings(request: Request) -> dict:
    return await scoring_settings.load_scoring_settings(_config_service(request))


@router.put("/scoring-settings")
async def put_scoring_settings(request: Request) -> dict:
    body = await _body(request)
    config_service = _config_service(request)
    try:
        settings = scoring_settings.normalize_scoring_settings(
            body, base=scoring_settings.DEFAULTS
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await config_service.set(
        scoring_settings.SCORING_SETTINGS_KEY, settings, updated_by=_user(request)
    )
    return settings


# --------------------------------------------------------------------------- #
# Correlation settings (Case window)
# --------------------------------------------------------------------------- #
@router.get("/correlation-settings")
async def get_correlation_settings(request: Request) -> dict:
    return await correlation_settings.load_correlation_settings(_config_service(request))


@router.put("/correlation-settings")
async def put_correlation_settings(request: Request) -> dict:
    body = await _body(request)
    config_service = _config_service(request)
    try:
        settings = correlation_settings.normalize_correlation_settings(
            body, base=correlation_settings.DEFAULTS
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await config_service.set(
        correlation_settings.CORRELATION_SETTINGS_KEY, settings, updated_by=_user(request)
    )
    return settings


def _user(request: Request) -> str:
    user = getattr(request.state, "user", None) or {}
    return str(user.get("username") or "ui")
