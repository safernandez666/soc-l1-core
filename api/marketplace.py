"""Plugin marketplace API.

``GET /plugins``, ``POST /plugins/{id}/enable``, ``POST /plugins/{id}/disable``,
``GET``/``POST /plugins/{id}/config``, ``POST /plugins/{id}/test-connection``.

Fully generic over whatever ``plugins.registry.load_registry()`` returns --
this module never special-cases a plugin by id. Adding a new plugin under
``plugins/<id>/`` with its own ``plugin.yaml`` requires zero changes here
(binding global constraint, phase-1 plan).

Review Focus item 5 (phase-1 plan): disabling the only currently-enabled
``connector``-type plugin would leave nothing ingesting alerts, so
``POST /plugins/{id}/disable`` refuses with ``409 {"error": "plugin_in_use",
...}`` in that one case. Every other disable (non-connector plugin, or a
connector plugin that isn't the last enabled one) succeeds normally.

Test-connection design (documented per the task-6 dispatch): this module
never invents plugin-specific network probes (that would mean special-casing
a plugin id here, which is forbidden). Instead ``POST
/plugins/{id}/test-connection`` does two fully generic things: (1) checks
that every field the manifest's ``config_schema`` marks ``required`` has a
non-empty effective value (defaults merged with the runtime override), and
(2) duck-types an optional hook -- if the plugin's loaded ``connector``/
``enricher``/``action`` object exposes an async ``test_connection(config)``
method, it is called and its result (or failure) is returned verbatim. No
plugin in this repo implements that hook today, so in practice every
test-connection result currently reflects step (1) only: "is the config
complete", not "did a live probe to the vendor succeed" -- the response's
``tested``/``success`` fields say so explicitly (``tested: false``,
``success: None``) rather than letting a config-completeness pass read as
"connectivity verified" (fix round 1, see task-6-report.md). A real live probe
per plugin (an auth-token call for Wazuh, an LDAP bind for AD) would require
either modifying Task 3/4's plugin modules to accept this API's
runtime-persisted config (out of scope for this task) or special-casing
plugin ids in this file (forbidden) -- so it is left as a documented,
forward-compatible hook rather than implemented now.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from agents.plugin_lookup import build_action_provider_map
from api.plugin_state import (
    config_key,
    effective_config,
    get_action_preferences,
    is_plugin_enabled,
    redact,
    required_fields,
    secret_fields,
    set_action_preference,
    set_plugin_enabled,
)

router = APIRouter()


def _registry(request: Request) -> dict:
    return request.app.state.plugin_registry


def _config_service(request: Request):
    return request.app.state.config_service


def _require_plugin(registry: dict, plugin_id: str) -> None:
    if plugin_id not in registry:
        raise HTTPException(status_code=404, detail=f"Unknown plugin '{plugin_id}'")


@router.get("/plugins")
async def list_plugins(request: Request) -> list[dict]:
    """List every registered plugin with its live enabled state."""
    registry = _registry(request)
    config_service = _config_service(request)

    out: list[dict] = []
    for plugin_id, loaded in sorted(registry.items()):
        manifest = loaded.manifest
        out.append(
            {
                "id": manifest.id,
                "label": manifest.label,
                "type": manifest.type,
                # Marketplace card metadata. ``category`` falls back to the
                # plugin's first declared type so the card always has a badge.
                "description": manifest.description,
                "icon": manifest.icon,
                "category": manifest.category or (manifest.type[0] if manifest.type else ""),
                "enabled": await is_plugin_enabled(config_service, plugin_id),
                "mitre_techniques": manifest.mitre_techniques,
                "action_types": manifest.action_types,
                "config_schema": manifest.config_schema,
            }
        )
    return out


@router.get("/plugins/action-providers")
async def list_action_providers(request: Request) -> list[dict]:
    """Which plugin executes each action type, and the alternatives.

    One row per action type any installed ``action`` plugin declares:
    ``candidates`` (every declaring plugin, with its enabled state),
    ``preferred`` (the operator's stored choice, if any) and ``selected``
    (what the planner will actually use right now -- only enabled plugins
    count, the preference wins when its plugin is enabled, otherwise the
    lowest id; ``None`` when no declaring plugin is enabled).
    """
    registry = _registry(request)
    config_service = _config_service(request)
    preferences = await get_action_preferences(config_service)
    enabled = {pid for pid in registry if await is_plugin_enabled(config_service, pid)}
    selected = build_action_provider_map(registry, enabled_ids=enabled, preferences=preferences)

    rows: dict[str, dict] = {}
    for plugin_id, loaded in sorted(registry.items()):
        manifest = loaded.manifest
        if "action" not in manifest.type:
            continue
        for action_type in manifest.action_types:
            row = rows.setdefault(action_type, {"action_type": action_type, "candidates": []})
            row["candidates"].append(
                {"id": plugin_id, "label": manifest.label, "enabled": plugin_id in enabled}
            )
    for action_type, row in rows.items():
        row["preferred"] = preferences.get(action_type)
        row["selected"] = selected.get(action_type)
    return [rows[key] for key in sorted(rows)]


@router.post("/plugins/action-providers")
async def set_action_provider(request: Request) -> dict:
    """``{"action_type": "block_ip", "plugin_id": "fortinet"}`` -- choose which
    plugin executes an action type; ``"plugin_id": null`` clears the choice.
    The plugin must exist, fill the ``action`` role and declare that type;
    it need not be enabled yet (the choice simply takes effect once it is).
    """
    registry = _registry(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - garbled/empty body
        body = None
    if not isinstance(body, dict) or not isinstance(body.get("action_type"), str):
        raise HTTPException(status_code=400, detail="Body must be {action_type: str, plugin_id: str | null}")
    action_type = body["action_type"]
    plugin_id = body.get("plugin_id")
    if plugin_id is not None:
        if not isinstance(plugin_id, str) or plugin_id not in registry:
            raise HTTPException(status_code=404, detail=f"Unknown plugin {plugin_id!r}")
        manifest = registry[plugin_id].manifest
        if "action" not in manifest.type or action_type not in manifest.action_types:
            raise HTTPException(
                status_code=409,
                detail=f"Plugin {plugin_id!r} does not execute action type {action_type!r}",
            )
    preferences = await set_action_preference(_config_service(request), action_type, plugin_id)
    return {"action_type": action_type, "preferred": preferences.get(action_type)}


@router.post("/plugins/{plugin_id}/enable")
async def enable_plugin_route(plugin_id: str, request: Request) -> dict:
    registry = _registry(request)
    _require_plugin(registry, plugin_id)
    await set_plugin_enabled(_config_service(request), plugin_id, True)
    return {"id": plugin_id, "enabled": True}


@router.post("/plugins/{plugin_id}/disable")
async def disable_plugin_route(plugin_id: str, request: Request):
    registry = _registry(request)
    _require_plugin(registry, plugin_id)
    config_service = _config_service(request)

    manifest = registry[plugin_id].manifest
    if "connector" in manifest.type and await is_plugin_enabled(config_service, plugin_id):
        other_enabled_connector_exists = False
        for other_id, other_loaded in registry.items():
            if other_id == plugin_id:
                continue
            if "connector" not in other_loaded.manifest.type:
                continue
            if await is_plugin_enabled(config_service, other_id):
                other_enabled_connector_exists = True
                break
        if not other_enabled_connector_exists:
            return JSONResponse(
                status_code=409,
                content={
                    "error": "plugin_in_use",
                    "detail": (
                        f"'{plugin_id}' is the only enabled connector-type plugin; "
                        "disabling it would leave nothing ingesting alerts."
                    ),
                },
            )

    await set_plugin_enabled(config_service, plugin_id, False)
    return {"id": plugin_id, "enabled": False}


@router.get("/plugins/{plugin_id}/config")
async def get_plugin_config(plugin_id: str, request: Request) -> dict:
    registry = _registry(request)
    _require_plugin(registry, plugin_id)
    manifest = registry[plugin_id].manifest
    config_service = _config_service(request)

    merged = await effective_config(config_service, plugin_id, manifest.config_schema)
    return {
        "id": plugin_id,
        "config": redact(merged, secret_fields(manifest.config_schema)),
        "config_schema": manifest.config_schema,
    }


@router.post("/plugins/{plugin_id}/config")
async def set_plugin_config(plugin_id: str, request: Request) -> dict:
    registry = _registry(request)
    _require_plugin(registry, plugin_id)
    manifest = registry[plugin_id].manifest
    config_service = _config_service(request)

    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - garbled/empty body
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Config body must be a JSON object")

    existing_override = await config_service.get(config_key(plugin_id), default={}) or {}
    merged_override = dict(existing_override)
    merged_override.update(body)
    await config_service.set(config_key(plugin_id), merged_override)

    merged = await effective_config(config_service, plugin_id, manifest.config_schema)
    return {
        "id": plugin_id,
        "config": redact(merged, secret_fields(manifest.config_schema)),
    }


@router.post("/plugins/{plugin_id}/test-connection")
async def test_plugin_connection(plugin_id: str, request: Request) -> dict:
    """See the module docstring's "Test-connection design" note.

    Response contract (fix round 1 -- see task-6-report.md): ``tested``
    tells you whether a live probe actually ran. ``success`` is only ever
    a real ``True``/``False`` when ``tested`` is ``True`` (a probe ran and
    gave a definite answer) OR when the config is known-incomplete (a
    definite ``False`` -- that much IS verified, no probe needed). When
    the config looks complete but no live probe exists for this plugin
    yet, ``success`` is ``None`` ("unknown/unverified") rather than
    ``True`` -- a config-completeness check is not a connectivity check,
    and the response must not let a caller read the first as the second.
    """
    registry = _registry(request)
    _require_plugin(registry, plugin_id)
    loaded = registry[plugin_id]
    manifest = loaded.manifest
    config_service = _config_service(request)

    merged = await effective_config(config_service, plugin_id, manifest.config_schema)
    missing = [field for field in required_fields(manifest.config_schema) if not merged.get(field)]
    if missing:
        return {
            "id": plugin_id,
            "success": False,
            "tested": False,
            "detail": f"Missing required config field(s): {', '.join(missing)}",
        }

    # Optional, fully generic live-probe hook (duck-typed, never by plugin
    # id): a plugin's connector/enricher/action object MAY expose an async
    # `test_connection(config: dict) -> dict | bool`.
    for attr in ("connector", "enricher", "action"):
        target: Any = getattr(loaded.module, attr, None)
        probe = getattr(target, "test_connection", None)
        if callable(probe):
            try:
                result = await probe(merged)
            except Exception as exc:  # noqa: BLE001 - a probe failure is a result, not a 500
                return {
                    "id": plugin_id,
                    "success": False,
                    "tested": True,
                    "detail": f"test_connection failed: {exc}",
                }
            if isinstance(result, dict):
                result.setdefault("id", plugin_id)
                result.setdefault("success", True)
                result.setdefault("tested", True)
                return result
            return {"id": plugin_id, "success": bool(result), "tested": True}

    return {
        "id": plugin_id,
        "success": None,
        "tested": False,
        "detail": (
            "Configuration looks complete (all required fields set), but this "
            "has NOT been verified against the vendor -- no live connectivity "
            "probe is implemented for this plugin yet. 'success' is unknown, "
            "not true."
        ),
    }
