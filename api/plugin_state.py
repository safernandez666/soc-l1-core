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

from agents.guardrails import GUARDRAILS_KEY


class ConfigServiceLike(Protocol):
    """Structural shape this module needs from a config service (real or fake)."""

    async def get(self, key: str, default: Any = None) -> Any: ...

    async def set(self, key: str, value: dict, updated_by: str = "system") -> None: ...


ENABLED_KEY_PREFIX = "plugin_enabled:"
CONFIG_KEY_PREFIX = "plugin_config:"

# Both prefixes share one underlying ConfigService/runtime_config table with
# the generic GET /config / POST /config/{key} routes in api/main.py (there is
# no separate storage mechanism for plugin state in this phase). That generic
# namespace is for arbitrary operator-set config, not for this API's own
# internal bookkeeping -- so api/main.py MUST treat any key under one of
# these prefixes as reserved: never returned by GET /config, and rejected by
# POST /config/{key}. Enforced centrally here (``is_reserved_config_key``)
# so the two call sites in api/main.py can't drift out of sync with each
# other or with a future third plugin-state prefix added here.
#
# Without this, a caller could flip a plugin's enabled state directly via
# POST /config/plugin_enabled:{id} -- completely bypassing marketplace.py's
# "last enabled connector" 409 guard -- and GET /config would echo back a
# plugin's secret config fields (API tokens, passwords) in cleartext, since
# the generic routes apply no schema-aware redaction at all. See
# task-6-report.md's "Fix round 1" entry for the finding this closes.
#
# ``agents.guardrails.GUARDRAILS_KEY`` (plain ``"guardrails"``, not a
# ``prefix:`` -- ``str.startswith`` still matches it exactly) is reserved
# for the identical reason, added in a later fix round: without this,
# ``POST /config/guardrails`` could silently overwrite or wipe the whole
# guardrail rule list, bypassing every validation ``api/guardrails.py``
# applies (escalate-needs-a-target, enum checks, server-assigned ids,
# non-blank names) -- and ``agents/guardrails.py``'s ``load_guardrails``
# treats a garbled stored value as "no rules" with only a logged warning,
# so a "block" rule wiped this way would stop firing with no error visible
# anywhere an operator looks. ``GET /config`` echoing the rule list back
# through a route with no filtering of its own was the second half of the
# same finding.
RESERVED_KEY_PREFIXES = (ENABLED_KEY_PREFIX, CONFIG_KEY_PREFIX, GUARDRAILS_KEY)


def enabled_key(plugin_id: str) -> str:
    """Config key storing ``{"enabled": bool}`` for *plugin_id*."""
    return f"{ENABLED_KEY_PREFIX}{plugin_id}"


def config_key(plugin_id: str) -> str:
    """Config key storing the runtime config override dict for *plugin_id*."""
    return f"{CONFIG_KEY_PREFIX}{plugin_id}"


def is_reserved_config_key(key: str) -> bool:
    """Whether *key* belongs to plugin-state bookkeeping, not generic config.

    The generic ``/config`` routes in ``api/main.py`` must never read or
    write a key for which this returns ``True`` -- those keys are owned
    exclusively by ``api/marketplace.py`` (via ``enable``/``disable``/
    ``config`` on a specific plugin), which is the only place that knows
    how to enforce the 409 guard and secret redaction correctly.
    """
    return key.startswith(RESERVED_KEY_PREFIXES)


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


async def operator_override(config_service: ConfigServiceLike, plugin_id: str) -> dict:
    """The RAW runtime config override an operator has persisted, if any.

    No manifest defaults are merged in here -- this is deliberately just
    "what did the operator actually set" (``{}`` when nothing was ever
    stored), unlike ``effective_config`` below. ``agents/plugin_lookup.py``
    needs exactly this to drive ``plugins.base.pick_config``'s 3-tier
    precedence: ``pick_config`` can only tell "the operator explicitly set
    this field" apart from "this is just the manifest's placeholder
    default" when it is handed the raw override, never the merged view (see
    the regression this closes, in this module's own module docstring
    history / the fix report under ``.superpowers/sdd/``).
    """
    return await config_service.get(config_key(plugin_id), default={}) or {}


async def effective_config(config_service: ConfigServiceLike, plugin_id: str, config_schema: dict) -> dict:
    """Merge manifest defaults with any persisted runtime override.

    Runtime override values win (precedence rule above); keys the override
    doesn't mention keep their manifest default.

    This is the UI-facing view -- "here's what's effectively configured,
    including fields the operator never touched" -- used by the
    marketplace API's ``GET /plugins/{id}/config`` route and friends.
    ``agents/plugin_lookup.py`` must NOT use this to build the ``cfg`` it
    feeds into a plugin's ``reconfigure``/``pick_config``: see
    ``operator_override`` above for why, and use that instead.
    """
    defaults = schema_defaults(config_schema)
    override = await operator_override(config_service, plugin_id)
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
