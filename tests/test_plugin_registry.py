"""Tests for the plugin manifest schema and registry loader.

``tests/fixtures/plugins/`` holds two fixture plugins side by side:

- ``good/`` -- a valid manifest + module, exercising the happy path.
- ``bad_missing_type/`` -- a manifest missing the required ``type`` key,
  exercising Review Focus item 1 (malformed manifests must fail loudly,
  naming the offending plugin id and file path, not be silently skipped).

``load_registry()`` globs every ``*/plugin.yaml`` directly under the
directory it is given, so each fixture is copied into its own single-plugin
subtree (``good_only/``, ``bad_only/``) per test to keep the two cases
independent of each other.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from plugins.registry import PluginLoadError, load_registry

FIXTURES_ROOT = Path(__file__).parent / "fixtures" / "plugins"


@pytest.fixture
def tmp_fixtures_dir(tmp_path: Path) -> Path:
    shutil.copytree(FIXTURES_ROOT / "good", tmp_path / "good_only" / "good")
    shutil.copytree(
        FIXTURES_ROOT / "bad_missing_type", tmp_path / "bad_only" / "bad_missing_type"
    )
    return tmp_path


def test_load_registry_loads_valid_plugin(tmp_fixtures_dir):
    registry = load_registry(tmp_fixtures_dir / "good_only")
    assert "good" in registry
    assert registry["good"].manifest.mitre_techniques == ["T1110"]


def test_load_registry_raises_on_missing_type_key(tmp_fixtures_dir):
    with pytest.raises(PluginLoadError, match="bad_missing_type"):
        load_registry(tmp_fixtures_dir / "bad_only")


# ---------------------------------------------------------------------------
# Identity invariants (final review cleanup): a manifest's id must be its own
# directory name, and no two plugins may claim the same id.
# ---------------------------------------------------------------------------


def _write_plugin(root: Path, dir_name: str, declared_id: str) -> Path:
    """Write a minimal valid connector plugin at ``root/dir_name``."""
    plugin_dir = root / dir_name
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        f'id: {declared_id}\ntype:\n  - connector\nlabel: "Fixture"\nconfig_schema: {{}}\n'
    )
    (plugin_dir / "__init__.py").write_text(
        "class _C:\n"
        "    async def ingest(self, raw: dict) -> dict:\n"
        "        return raw\n"
        "\n"
        "connector = _C()\n"
    )
    return plugin_dir


def test_load_registry_raises_when_manifest_id_does_not_match_directory(tmp_path: Path):
    """The id names the imported module, the marketplace routes, the config
    keys and a response action's provider_id -- a mismatch must fail loudly.
    """
    root = tmp_path / "mismatch"
    _write_plugin(root, "wazuh_clone", declared_id="wazuh")

    with pytest.raises(PluginLoadError) as excinfo:
        load_registry(root)

    message = str(excinfo.value)
    assert "wazuh_clone" in message
    assert "does not match its directory name" in message


def test_load_registry_raises_on_duplicate_plugin_id_naming_both_paths(tmp_path: Path):
    """Two directories claiming one id would silently shadow each other in
    the registry dict (and in ``sys.modules``); the error must name both.

    ``load_registry`` walks ``sorted(glob(...))``, so ``alpha`` (whose id
    legitimately matches its directory) loads first and ``beta`` -- which
    also declares ``id: alpha`` -- trips the duplicate guard.
    """
    root = tmp_path / "dupes"
    first = _write_plugin(root, "alpha", declared_id="alpha")
    second = _write_plugin(root, "beta", declared_id="alpha")

    with pytest.raises(PluginLoadError) as excinfo:
        load_registry(root)

    message = str(excinfo.value)
    assert "duplicate plugin id" in message
    assert str(second / "plugin.yaml") in message
    assert str(first / "plugin.yaml") in message


def test_manifest_action_types_default_to_empty_and_load_from_yaml(tmp_path: Path):
    """``action_types`` is optional (connector/enricher-only plugins have
    none) and round-trips through manifest validation when declared.
    """
    root = tmp_path / "action_types"
    plugin_dir = root / "acty"
    plugin_dir.mkdir(parents=True)
    (plugin_dir / "plugin.yaml").write_text(
        'id: acty\ntype:\n  - action\nlabel: "Acty"\nconfig_schema: {}\n'
        "action_types:\n  - block_ip\n  - isolate_host\n"
    )
    (plugin_dir / "__init__.py").write_text(
        "class _A:\n"
        "    async def execute(self, action, dry_run: bool = False) -> dict:\n"
        "        return {'status': 'simulated'}\n"
        "\n"
        "action = _A()\n"
    )

    registry = load_registry(root)
    assert registry["acty"].manifest.action_types == ["block_ip", "isolate_host"]

    # The repo's own enricher-only-ish manifest has none declared for a
    # connector role, proving the field is genuinely optional.
    other = _write_plugin(root, "noacty", declared_id="noacty")
    assert other.exists()
    registry = load_registry(root)
    assert registry["noacty"].manifest.action_types == []
