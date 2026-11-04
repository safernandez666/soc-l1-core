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

import structlog

logger = structlog.get_logger(__name__)


def build_action_provider_map(registry: dict | None) -> dict[str, str]:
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

    Conflicts (two plugins declaring the same action type) are resolved
    deterministically -- lowest plugin id wins -- and logged. Picking a
    winner silently-but-stably is better than a random one per process
    start; which plugin *should* win when an operator installs two
    overlapping action plugins is a product decision for a later phase
    (e.g. an explicit per-action-type preference in runtime config).
    """
    mapping: dict[str, str] = {}
    for plugin_id, loaded in sorted((registry or {}).items()):
        manifest = getattr(loaded, "manifest", None)
        if manifest is None or "action" not in getattr(manifest, "type", []):
            continue
        for action_type in getattr(manifest, "action_types", None) or []:
            key = str(action_type)
            if key in mapping:
                logger.warning(
                    "action_type_declared_by_multiple_plugins",
                    action_type=key,
                    kept=mapping[key],
                    ignored=plugin_id,
                )
                continue
            mapping[key] = plugin_id
    return mapping
