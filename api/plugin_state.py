"""Shared helpers for reading/writing a plugin's enabled-state and config
override via Task 1's ``ConfigService``.

Factored out of ``api/marketplace.py`` so ``api/mitre.py`` can read the same
"is plugin X enabled" convention without duplicating (and risking drift on)
the storage key format. Neither module ever special-cases a plugin by id --
these helpers only take a ``plugin_id`` string and a ``config_schema`` dict,
both supplied generically by whatever the registry loaded.

Storage precedence (per the brief's Interfaces section): a runtime override
persisted here via ``ConfigService`` always wins over the registry
manifest's own ``config_schema`` default. There is no ``.env`` layer in this
phase (unlike the fork's ``shared/integrations.py``), so that's the whole
precedence chain.
"""

from __future__ import annotations

from typing import Any, Protocol


class ConfigServiceLike(Protocol):
    """Structural shape this module needs from a config service (real or fake)."""

    async def get(self, key: str, default: Any = None) -> Any: ...

    async def set(self, key: str, value: dict, updated_by: str = "system") -> None: ...


ENABLED_KEY_PREFIX = "plugin_enabled:"
CONFIG_KEY_PREFIX = "plugin_config:"


def enabled_key(plugin_id: str) -> str:
    """Config key storing ``{"enabled": bool}`` for *plugin_id*."""
    return f"{ENABLED_KEY_PREFIX}{plugin_id}"


def config_key(plugin_id: str) -> str:
    """Config key storing the runtime config override dict for *plugin_id*."""
    return f"{CONFIG_KEY_PREFIX}{plugin_id}"


async def is_plugin_enabled(config_service: ConfigServiceLike, plugin_id: str) -> bool:
    """Whether *plugin_id* is currently enabled (default: disabled)."""
    stored = await config_service.get(enabled_key(plugin_id), default={"enabled": False})
    return bool((stored or {}).get("enabled", False))


async def set_plugin_enabled(config_service: ConfigServiceLike, plugin_id: str, enabled: bool) -> None:
    """Persist *plugin_id*'s enabled/disabled state."""
    await config_service.set(enabled_key(plugin_id), {"enabled": enabled})


def schema_defaults(config_schema: dict) -> dict:
    """Default values declared by a manifest's ``config_schema.properties``."""
    props = config_schema.get("properties", {}) if isinstance(config_schema, dict) else {}
    return {name: spec.get("default") for name, spec in props.items()}


def required_fields(config_schema: dict) -> list[str]:
    """Field names a manifest's ``config_schema`` marks as ``required``."""
    if not isinstance(config_schema, dict):
        return []
    return list(config_schema.get("required", []))


def secret_fields(config_schema: dict) -> set[str]:
    """Field names a manifest's ``config_schema`` marks ``secret: true``."""
    props = config_schema.get("properties", {}) if isinstance(config_schema, dict) else {}
    return {name for name, spec in props.items() if spec.get("secret") is True}


async def effective_config(config_service: ConfigServiceLike, plugin_id: str, config_schema: dict) -> dict:
    """Merge manifest defaults with any persisted runtime override.

    Runtime override values win (precedence rule above); keys the override
    doesn't mention keep their manifest default.
    """
    defaults = schema_defaults(config_schema)
    override = await config_service.get(config_key(plugin_id), default={}) or {}
    merged = dict(defaults)
    merged.update(override)
    return merged


def redact(effective: dict, secrets: set[str]) -> dict:
    """Return a copy of *effective* with any set secret field masked.

    Platform-wide contract (see ``plugins/schema.py``'s ``PluginManifest``
    docstring): fields marked ``secret: true`` in a manifest's
    ``config_schema`` are never echoed back by this API in the clear. An
    unset secret stays falsy (``None``/``""``) rather than being masked, so a
    caller can still tell "not configured" apart from "configured".
    """
    out = dict(effective)
    for field in secrets:
        if out.get(field):
            out[field] = "********"
    return out
