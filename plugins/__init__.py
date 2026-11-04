"""Plugin system for the SOC L1 platform.

Concrete integrations live in ``plugins/<id>/`` as a manifest
(``plugin.yaml``, validated against ``plugins.schema.PluginManifest``) plus a
module (``plugins/<id>/__init__.py``) exposing whichever of
``connector``/``enricher``/``action`` instances the manifest's ``type`` list
declares, each satisfying the matching protocol in ``plugins.base``.

``plugins.registry.load_registry()`` discovers and loads every plugin under
a directory into a ``dict[str, LoadedPlugin]``.

This package and every ``plugins/<id>/`` subpackage must stay vendor- and
company-agnostic: no client-specific branding, playbooks, or hardcoded
integration logic belongs here, only the generic loading machinery and
plugins general enough to ship with the platform itself.
"""
