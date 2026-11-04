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
