"""Plugin discovery and loading.

``load_registry()`` globs ``plugins_dir/*/plugin.yaml``, parses each with
``yaml.safe_load``, validates it against ``PluginManifest``, then
``importlib``-imports the sibling ``plugins/<id>/__init__.py`` and checks it
exposes an attribute matching each declared ``type`` entry.

Review Focus item 1 (phase-1 plan): a malformed or missing ``plugin.yaml``
(bad YAML, missing required key, unknown ``type``) -- or a module missing an
attribute its own manifest declares -- must fail loudly at load time, naming
the offending plugin id and file path, never be silently skipped nor crash
the process with an opaque/unrelated traceback. Every failure path below
raises ``PluginLoadError`` with both pieces of information attached.

Two identity invariants are enforced on top of schema validation (final
review cleanup): a manifest's ``id`` must equal its own directory name, and
no two plugins may claim the same ``id``. Both would otherwise fail
silently and confusingly -- the id is what names the imported module
(``plugins.<id>``), the marketplace's routes and config keys, and a response
action's ``provider_id``.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType

import yaml
from pydantic import ValidationError

from plugins.schema import PluginManifest

_TYPE_TO_ATTR = {
    "connector": "connector",
    "enricher": "enricher",
    "action": "action",
}


class PluginLoadError(Exception):
    """Raised when a plugin's manifest or module fails to load correctly.

    Always carries the offending plugin id and manifest path, both folded
    into the exception message, so a load failure can be diagnosed from the
    message alone (e.g. in a startup log) without needing the exception's
    attributes.
    """

    def __init__(self, plugin_id: str, path: Path, reason: str) -> None:
        self.plugin_id = plugin_id
        self.path = path
        self.reason = reason
        super().__init__(f"plugin '{plugin_id}' ({path}): {reason}")


@dataclass
class LoadedPlugin:
    """A successfully loaded plugin: its validated manifest and its module."""

    manifest: PluginManifest
    module: ModuleType


def load_registry(plugins_dir: Path) -> dict[str, LoadedPlugin]:
    """Load every plugin found directly under ``plugins_dir`` into a registry.

    Args:
        plugins_dir: Directory containing one subdirectory per plugin, each
            with a ``plugin.yaml`` manifest and an ``__init__.py`` module.

    Returns:
        A mapping of plugin id -> ``LoadedPlugin``.

    Raises:
        PluginLoadError: On any malformed manifest (invalid YAML, not a
            mapping, failing ``PluginManifest`` validation), on a manifest
            whose ``id`` does not match its own directory name, on two
            plugins claiming the same ``id``, or on a module missing an
            attribute its manifest's ``type`` list declares. Loading stops
            at the first failure -- a bad plugin fails the whole load loudly
            rather than being silently dropped.
    """
    plugins_dir = Path(plugins_dir)
    registry: dict[str, LoadedPlugin] = {}
    # plugin id -> the manifest path that claimed it, for the duplicate-id
    # error message below.
    claimed_ids: dict[str, Path] = {}

    for manifest_path in sorted(plugins_dir.glob("*/plugin.yaml")):
        plugin_dir = manifest_path.parent
        # Best-effort id for error reporting until/unless the manifest
        # validates and gives us its own authoritative `id` field.
        fallback_plugin_id = plugin_dir.name

        try:
            raw = yaml.safe_load(manifest_path.read_text())
        except yaml.YAMLError as exc:
            raise PluginLoadError(
                fallback_plugin_id, manifest_path, f"invalid YAML: {exc}"
            ) from exc

        if not isinstance(raw, dict):
            raise PluginLoadError(
                fallback_plugin_id,
                manifest_path,
                "plugin.yaml must contain a mapping of fields",
            )

        reported_plugin_id = raw.get("id", fallback_plugin_id)

        try:
            manifest = PluginManifest.model_validate(raw)
        except ValidationError as exc:
            raise PluginLoadError(
                reported_plugin_id, manifest_path, f"invalid manifest: {exc}"
            ) from exc

        plugin_id = manifest.id

        # Two plugins claiming the same id would silently shadow each other
        # in the registry dict (and in ``sys.modules`` as
        # ``plugins.<id>``), so whichever loaded last would win invisibly.
        # Checked before the directory-name rule below so the error names
        # BOTH offending manifests rather than only the second one's
        # mismatched directory.
        if plugin_id in claimed_ids:
            raise PluginLoadError(
                plugin_id,
                manifest_path,
                f"duplicate plugin id: already declared by {claimed_ids[plugin_id]}",
            )

        # A plugin's id IS its directory name: ``_import_plugin_module``
        # imports the directory's ``__init__.py`` under the module name
        # ``plugins.<manifest id>``, and every other subsystem addresses a
        # plugin by that id (marketplace routes, config/enabled-state keys,
        # a response action's ``provider_id``). A mismatch makes the id and
        # the code it names diverge, so it is rejected rather than
        # tolerated.
        if plugin_id != plugin_dir.name:
            raise PluginLoadError(
                plugin_id,
                manifest_path,
                f"manifest id {plugin_id!r} does not match its directory name "
                f"{plugin_dir.name!r}; a plugin's id must be its directory name",
            )

        claimed_ids[plugin_id] = manifest_path
        module = _import_plugin_module(plugin_id, plugin_dir, manifest_path)

        for plugin_type in manifest.type:
            attr = _TYPE_TO_ATTR[plugin_type]
            if not hasattr(module, attr):
                raise PluginLoadError(
                    plugin_id,
                    manifest_path,
                    f"module {plugin_dir / '__init__.py'} missing required "
                    f"attribute '{attr}' declared by type '{plugin_type}'",
                )

        registry[plugin_id] = LoadedPlugin(manifest=manifest, module=module)

    return registry


def _import_plugin_module(plugin_id: str, plugin_dir: Path, manifest_path: Path) -> ModuleType:
    """Import ``plugin_dir/__init__.py`` as ``plugins.<plugin_id>``."""
    init_path = plugin_dir / "__init__.py"
    if not init_path.exists():
        raise PluginLoadError(plugin_id, manifest_path, f"missing module file: {init_path}")

    module_name = f"plugins.{plugin_id}"
    spec = importlib.util.spec_from_file_location(module_name, init_path)
    if spec is None or spec.loader is None:
        raise PluginLoadError(
            plugin_id, manifest_path, f"could not build an import spec for {init_path}"
        )

    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
    except Exception as exc:  # noqa: BLE001 - any import-time failure must become a PluginLoadError
        sys.modules.pop(module_name, None)
        raise PluginLoadError(plugin_id, manifest_path, f"failed to import module: {exc}") from exc

    return module
