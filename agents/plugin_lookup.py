"""Runtime lookups derived from the plugin registry.

This module exists so that "which plugin executes action type X?" is
answered *from the registry* at runtime rather than from a hardcoded,
vendor-named table. Before this, ``core/models.py`` carried an
``ACTION_TYPE_PROVIDER_IDS`` dict mapping ``ActionType.BLOCK_IP -> "wazuh"``,
``ActionType.DISABLE_USER -> "ad"`` and so on, which meant adding a third
action plugin required editing a core model module -- exactly the
multi-point edit the platform's "adding a plugin requires zero changes
outside plugins/<id>/" constraint forbids.

Each plugin now declares its own supported action types in its manifest
(``action_types`` in ``plugins/<id>/plugin.yaml``, see
``plugins.schema.PluginManifest``), and the mapping is built from those
declarations. Nothing here -- or anywhere under ``agents/`` -- names a
vendor or a plugin id.
"""

from __future__ import annotations

from typing import Any, NamedTuple, Optional

import structlog

from api.plugin_state import get_action_preferences, is_plugin_enabled, operator_override

logger = structlog.get_logger(__name__)


class ResolvedPlugin(NamedTuple):
    """An enabled plugin's role object plus its operator-set config override.

    ``config`` is the raw override an operator persisted via the
    marketplace, if any (``{}`` otherwise) -- NOT merged with the
    manifest's ``config_schema`` defaults. See ``_plugin_config``'s
    docstring for why that distinction matters once this is fed into a
    plugin's ``reconfigure``/``plugins.base.pick_config``.
    """

    plugin_id: str
    obj: Any
    config: dict


def build_action_provider_map(
    registry: dict | None,
    *,
    enabled_ids: set[str] | None = None,
    preferences: dict[str, str] | None = None,
) -> dict[str, str]:
    """Map each declared action-type string to the plugin id that executes it.

    Args:
        registry: The plugin registry as returned by
            ``plugins.registry.load_registry()`` (plugin id ->
            ``LoadedPlugin``). ``None``/empty yields an empty map, in which
            case planned actions simply carry ``provider_id=None`` -- which
            ``agents/executor_agent.py`` already handles gracefully.

    Returns:
        ``{action_type_value: plugin_id}``, e.g. ``{"block_ip": "wazuh",
        "disable_user": "ad"}``. Only plugins whose manifest declares the
        ``action`` role contribute entries; an ``action_types`` entry on a
        plugin with no ``action`` role is ignored (it could never be
        dispatched to).

    *enabled_ids*, when given, restricts the candidates to those plugins
    (``resolve_action_providers`` passes the currently ENABLED ones): a
    disabled plugin must never be chosen, or every action of that type
    would be planned against a provider the executor then refuses.

    Conflicts (two candidates declaring the same action type) are resolved
    by *preferences* -- ``{action_type: plugin_id}``, the operator's choice
    stored via ``api/plugin_state.set_action_preference`` -- when the
    preferred plugin is a candidate; otherwise deterministically, lowest
    plugin id wins, and the conflict is logged so it is visible.
    """
    candidates: dict[str, list[str]] = {}
    for plugin_id, loaded in sorted((registry or {}).items()):
        if enabled_ids is not None and plugin_id not in enabled_ids:
            continue
        manifest = getattr(loaded, "manifest", None)
        if manifest is None or "action" not in getattr(manifest, "type", []):
            continue
        for action_type in getattr(manifest, "action_types", None) or []:
            candidates.setdefault(str(action_type), []).append(plugin_id)

    mapping: dict[str, str] = {}
    for key, plugin_ids in candidates.items():
        preferred = (preferences or {}).get(key)
        if preferred in plugin_ids:
            mapping[key] = preferred
        else:
            mapping[key] = plugin_ids[0]
            if len(plugin_ids) > 1:
                logger.warning(
                    "action_type_declared_by_multiple_plugins",
                    action_type=key,
                    kept=mapping[key],
                    ignored=plugin_ids[1:],
                    hint="set a preference via POST /plugins/action-providers",
                )
    return mapping


async def resolve_action_providers(registry: dict | None, config_service: Any) -> dict[str, str]:
    """The ``build_action_provider_map`` an agent should plan with RIGHT NOW:
    only enabled plugins, honouring the operator's per-action-type
    preference. Called per incident, like the other resolvers here, so an
    operator enabling Fortinet and preferring it for ``block_ip`` takes
    effect on the next incident, not the next restart. With no config
    service (dev/tests) every registered plugin counts as enabled."""
    if config_service is None:
        return build_action_provider_map(registry)
    enabled = {r.plugin_id for r in await resolve_enabled_plugins(registry, config_service, "action")}
    preferences = await get_action_preferences(config_service)
    return build_action_provider_map(registry, enabled_ids=enabled, preferences=preferences)


# ---------------------------------------------------------------------------
# Enabled-state + operator-override resolution (finding C2)
# ---------------------------------------------------------------------------
#
# Before this, ``EnrichmentAgent``/``ExecutorAgent`` iterated the whole
# registry with no enabled-state filter, and the plugins built their vendor
# clients from ``os.environ`` at import time -- so neither the marketplace's
# enable/disable toggle nor its config form had any runtime effect at all.
#
# These helpers are deliberately *called per incident*, not cached at agent
# startup: an operator disabling a plugin (or fixing its credentials) must
# take effect on the next incident, not on the next process restart. They
# reuse ``api/plugin_state.py``'s key scheme and precedence rather than
# re-deriving them, so the agents and the marketplace API can never drift
# apart on what "enabled" or "the effective config" means.


async def _plugin_config(config_service: Any, plugin_id: str) -> dict:
    """The operator's RAW stored config override for this plugin, if any.

    Deliberately NOT ``api.plugin_state.effective_config`` (regression
    found in re-review of finding C2's fix): that function merges the
    manifest's own ``config_schema`` defaults into the result, which a
    plugin's ``reconfigure``/``plugins.base.pick_config`` cannot then tell
    apart from a field the operator genuinely set. Since manifest defaults
    are typically non-empty (e.g. a placeholder host/IP, or a boolean
    default), that merge made ``pick_config`` treat "operator never
    touched this field" as "operator explicitly set it to the manifest's
    placeholder", silently overwriting every plugin's environment-derived
    configuration with manifest defaults even with zero operator overrides
    stored. ``api.plugin_state.operator_override`` returns just the raw
    override (``{}`` when the operator has set nothing), which lets
    ``pick_config``'s fallback to the plugin's current (environment-
    derived) value actually fire.
    """
    return await operator_override(config_service, plugin_id)


def apply_config(plugin_obj: Any, config: dict) -> None:
    """Push *config* into *plugin_obj* if it accepts runtime reconfiguration.

    Duck-typed against ``plugins.base.ReconfigurablePlugin`` -- a plugin
    that doesn't implement ``reconfigure`` simply keeps whatever it built at
    import time. A failure inside a plugin's own ``reconfigure`` is logged
    and swallowed: a bad stored config value must not take down the agent,
    and the plugin keeps its previous (working) configuration.
    """
    if not config:
        return
    reconfigure = getattr(plugin_obj, "reconfigure", None)
    if not callable(reconfigure):
        return
    try:
        reconfigure(config)
    except Exception as exc:  # noqa: BLE001 -- one plugin's bad config is not fatal
        logger.warning("plugin_reconfigure_failed", error=str(exc))


async def resolve_enabled_plugins(
    registry: dict | None,
    config_service: Any,
    role: str,
) -> list[ResolvedPlugin]:
    """Every ENABLED plugin that fills *role*, with its raw config override.

    Args:
        registry: ``plugins.registry.load_registry()``'s output.
        config_service: A ``core.config_service.ConfigService`` (or the
            structural equivalent -- see
            ``api.plugin_state.ConfigServiceLike``). ``None`` means no
            config service is wired into this agent: there is then nothing
            to read an enabled state or an override from, so every
            registered plugin is treated as enabled and left with its
            import-time (environment-derived) configuration. That is the
            dev/test fallback only -- a deployment that wires a
            ``ConfigService`` gets the real behaviour, in which a plugin is
            DISABLED until an operator enables it (see
            ``api.plugin_state.is_plugin_enabled``'s default).
        role: ``"connector"``, ``"enricher"`` or ``"action"``.

    Returns:
        ``ResolvedPlugin`` entries in registry order. A plugin that declares
        *role* in its manifest but exposes no matching attribute is skipped
        (``load_registry`` already rejects that at load time, so this is
        only reachable for a hand-built registry).
    """
    resolved: list[ResolvedPlugin] = []
    for plugin_id, loaded in (registry or {}).items():
        manifest = getattr(loaded, "manifest", None)
        if manifest is None or role not in getattr(manifest, "type", []):
            continue
        plugin_obj = getattr(getattr(loaded, "module", None), role, None)
        if plugin_obj is None:
            continue

        config: dict = {}
        if config_service is not None:
            if not await is_plugin_enabled(config_service, plugin_id):
                logger.debug("plugin_skipped_disabled", plugin=plugin_id, role=role)
                continue
            config = await _plugin_config(config_service, plugin_id)

        resolved.append(ResolvedPlugin(plugin_id=plugin_id, obj=plugin_obj, config=config))
    return resolved


async def resolve_action_plugin(
    registry: dict | None,
    config_service: Any,
    provider_id: Optional[str],
) -> tuple[Any, Optional[str]]:
    """Resolve one action plugin by id, live.

    Returns ``(plugin_action, None)`` when *provider_id* names a registered,
    ``action``-role, currently-ENABLED plugin (already reconfigured with its
    operator config override), or ``(None, reason)`` with a human-readable reason
    otherwise. The reason distinguishes "no such plugin" from "that plugin
    is disabled", because those call for completely different operator
    responses.
    """
    if not provider_id:
        return None, "action carries no provider_id (no plugin declares this action type)"

    for resolved in await resolve_enabled_plugins(registry, config_service, "action"):
        if resolved.plugin_id == provider_id:
            apply_config(resolved.obj, resolved.config)
            return resolved.obj, None

    loaded = (registry or {}).get(provider_id)
    if loaded is None:
        return None, f"no action plugin registered for provider_id {provider_id!r}"
    if "action" not in getattr(getattr(loaded, "manifest", None), "type", []):
        return None, f"plugin {provider_id!r} declares no 'action' role"
    return None, f"action plugin {provider_id!r} is disabled"
