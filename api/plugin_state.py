"""Shared helpers for reading/writing a plugin's enabled-state and config
override via Task 1's ``ConfigService``.

Factored out of ``api/marketplace.py`` so ``api/mitre.py`` can read the same
"is plugin X enabled" convention without duplicating (and risking drift on)
the storage key format. Neither module ever special-cases a plugin by id --
these helpers only take a ``plugin_id`` string and a ``config_schema`` dict,
both supplied generically by whatever the registry loaded.

Storage precedence: a runtime override persisted here via ``ConfigService``
(what an operator set in the marketplace UI) wins over an environment
variable, which wins over the registry manifest's own ``config_schema``
default. The environment layer is declared per field in each
``plugin.yaml`` (``env: WAZUH_API_URL`` on a property) -- the same
variables the plugin's own clients read -- so a deployment configured
purely through ``.env`` (see ``.env.example``) shows up in the marketplace
as already configured and "Probar conexión" works without re-typing every
value in the UI. Nothing here knows any plugin or variable by name.
"""

from __future__ import annotations

import os
from typing import Any, Protocol

from agents.guardrails import GUARDRAILS_KEY
from core.llm_settings import LLM_SETTINGS_KEY as _LLM_SETTINGS_KEY
from core.entity_lists import LISTS_KEY as _LISTS_KEY
from core.risk_adjustments import RISK_ADJUSTMENTS_KEY as _RISK_ADJUSTMENTS_KEY
from core.scoring_settings import SCORING_SETTINGS_KEY as _SCORING_SETTINGS_KEY
from core.correlation_settings import CORRELATION_SETTINGS_KEY as _CORRELATION_SETTINGS_KEY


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
# Operator preference of which plugin executes each action type when more
# than one enabled plugin declares it (e.g. ``block_ip`` on both Wazuh and
# Fortinet). Stored as ``{"preferences": {"block_ip": "fortinet"}}``;
# reserved for the same reason as the prefixes above.
ACTION_PROVIDERS_KEY = "action_providers"

# Operator-stored authentication settings (api/settings.py): SSO provider,
# group -> profile mapping, local account. Reserved for the same reason.
AUTH_SETTINGS_KEY = "auth_settings"
# Client branding (org name + logo URL) shown in the sidebar, the login page
# and case reports (api/branding.py). Reserved for the same reason.
BRANDING_KEY = "branding"
LLM_SETTINGS_KEY = _LLM_SETTINGS_KEY   # narrator LLM settings (core.llm_settings)
LISTS_KEY = _LISTS_KEY                 # named entity lists (core.entity_lists)
RISK_ADJUSTMENTS_KEY = _RISK_ADJUSTMENTS_KEY  # risk-score adjustments (core.risk_adjustments)
SCORING_SETTINGS_KEY = _SCORING_SETTINGS_KEY  # business-hours/tz/off-hours weight (core.scoring_settings)
CORRELATION_SETTINGS_KEY = _CORRELATION_SETTINGS_KEY  # case correlation window (core.correlation_settings)

RESERVED_KEY_PREFIXES = (
    ENABLED_KEY_PREFIX, CONFIG_KEY_PREFIX, GUARDRAILS_KEY, ACTION_PROVIDERS_KEY, AUTH_SETTINGS_KEY,
    BRANDING_KEY, LLM_SETTINGS_KEY, LISTS_KEY, RISK_ADJUSTMENTS_KEY, SCORING_SETTINGS_KEY,
    CORRELATION_SETTINGS_KEY,
)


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


async def get_action_preferences(config_service: ConfigServiceLike) -> dict[str, str]:
    """``{action_type: plugin_id}`` the operator chose; ``{}`` when none."""
    stored = await config_service.get(ACTION_PROVIDERS_KEY, default={}) or {}
    prefs = stored.get("preferences") if isinstance(stored, dict) else None
    return {str(k): str(v) for k, v in (prefs or {}).items()}


async def set_action_preference(
    config_service: ConfigServiceLike, action_type: str, plugin_id: str | None
) -> dict[str, str]:
    """Persist (or, with ``None``, clear) the preferred plugin for *action_type*."""
    prefs = await get_action_preferences(config_service)
    if plugin_id is None:
        prefs.pop(action_type, None)
    else:
        prefs[action_type] = plugin_id
    await config_service.set(ACTION_PROVIDERS_KEY, {"preferences": prefs})
    return prefs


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


def _coerce(raw: str, declared_type: Any) -> Any:
    """Turn an environment string into the field's declared JSON-schema type.

    Booleans accept the usual spellings; an integer that doesn't parse is
    returned as the raw string rather than raised -- a bad value should
    surface in the UI as what it is, not take the whole config route down.
    """
    if declared_type == "boolean":
        return raw.strip().lower() in ("1", "true", "yes", "on")
    if declared_type == "integer":
        try:
            return int(raw.strip())
        except ValueError:
            return raw
    return raw


def env_values(config_schema: dict) -> dict:
    """Values for every property whose manifest spec names an ``env`` variable
    that is currently set and non-empty. An unset or empty variable
    contributes nothing, so the manifest default still applies."""
    props = config_schema.get("properties", {}) if isinstance(config_schema, dict) else {}
    values: dict = {}
    for name, spec in props.items():
        var = spec.get("env") if isinstance(spec, dict) else None
        if not var:
            continue
        raw = os.environ.get(var, "")
        if raw == "":
            continue
        values[name] = _coerce(raw, spec.get("type"))
    return values


async def effective_config(config_service: ConfigServiceLike, plugin_id: str, config_schema: dict) -> dict:
    """Merge manifest defaults, environment variables and the persisted
    runtime override, in that order of increasing precedence (see the
    module docstring).

    This is the UI-facing view -- "here's what's effectively configured,
    including fields the operator never touched" -- used by the
    marketplace API's ``GET /plugins/{id}/config`` route and friends.
    ``agents/plugin_lookup.py`` must NOT use this to build the ``cfg`` it
    feeds into a plugin's ``reconfigure``/``pick_config``: see
    ``operator_override`` above for why, and use that instead (the
    plugins' own clients already read the same environment variables).
    """
    merged = schema_defaults(config_schema)
    merged.update(env_values(config_schema))
    merged.update(await operator_override(config_service, plugin_id))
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
