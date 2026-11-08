"""Manifest schema for ``plugins/<id>/plugin.yaml``.

``PluginManifest`` is the pydantic v2 model every parsed ``plugin.yaml`` is
validated against in ``plugins.registry.load_registry()``.
``PLUGIN_MANIFEST_JSON_SCHEMA`` is the JSON Schema generated from it --
usable by tooling (editors, a future marketplace UI's config-form renderer,
docs) that wants to validate or describe ``plugin.yaml`` without importing
pydantic.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

PluginType = Literal["connector", "enricher", "action"]


class PluginManifest(BaseModel):
    """Validated contents of a single plugin's ``plugin.yaml``.

    Attributes:
        id: Unique plugin identifier; must match its directory name under
            ``plugins/``.
        type: Which role(s) this plugin fills. A plugin's
            ``plugins/<id>/__init__.py`` must expose an attribute matching
            each entry (``connector``, ``enricher``, or ``action``).
        config_schema: JSON-Schema-shaped dict describing this plugin's own
            configuration fields (e.g. API URL, credentials). Fields marked
            ``secret: true`` within it are never echoed back by API
            responses (platform-wide contract, enforced by the marketplace
            API, not by this model).
        mitre_techniques: MITRE ATT&CK technique IDs this plugin covers, used
            to compute MITRE coverage from enabled plugins only.
        label: Human-readable display name for the marketplace UI.
        action_types: Which response-action types this plugin's ``action``
            object can execute, as the string VALUES of
            ``core.models.ActionType`` (e.g. ``"block_ip"``,
            ``"disable_user"``). This is what lets the pipeline answer "which
            plugin backs this action type?" at runtime, from the registry,
            instead of a hardcoded vendor map in ``core/models.py`` -- see
            ``agents/plugin_lookup.build_action_provider_map``. Only
            meaningful on a plugin that declares the ``action`` type; empty
            (the default) on connector/enricher-only plugins.
    """

    id: str
    type: list[PluginType]
    config_schema: dict
    mitre_techniques: list[str] = Field(default_factory=list)
    label: str
    action_types: list[str] = Field(default_factory=list)
    # Marketplace card metadata (optional; the UI falls back to label/type):
    #   description -- one line on what the plugin does, shown under the name;
    #   icon        -- path to an SVG under /static/assets/plugins/, or empty;
    #   category    -- a coarse grouping for the card badge; defaults to the
    #                  first declared type.
    description: str = ""
    icon: str = ""
    category: str = ""


PLUGIN_MANIFEST_JSON_SCHEMA: dict = PluginManifest.model_json_schema()
"""JSON Schema for ``plugin.yaml``, derived from ``PluginManifest``."""
