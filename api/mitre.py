"""MITRE ATT&CK coverage API.

``GET /mitre/coverage`` -- computed purely from ENABLED plugins' manifests
against the static reference matrix in ``data/mitre_attack_matrix.json``.
Never hardcodes a plugin id or technique: adding a new plugin with its own
``mitre_techniques`` list in its manifest changes this endpoint's output
automatically, with zero changes to this file.
"""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter, Request

from api.plugin_state import is_plugin_enabled

router = APIRouter()

_MATRIX_PATH = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"


def _load_matrix() -> dict:
    with _MATRIX_PATH.open() as handle:
        return json.load(handle)


@router.get("/mitre/coverage")
async def mitre_coverage(request: Request) -> dict:
    registry = request.app.state.plugin_registry
    config_service = request.app.state.config_service

    matrix = _load_matrix()
    total = matrix.get("technique_count", len(matrix.get("techniques", [])))

    by_plugin: dict[str, list[str]] = {}
    covered: set[str] = set()
    for plugin_id, loaded in registry.items():
        if not await is_plugin_enabled(config_service, plugin_id):
            continue
        techniques = list(loaded.manifest.mitre_techniques)
        by_plugin[plugin_id] = techniques
        covered.update(techniques)

    covered_list = sorted(covered)
    return {
        "covered": covered_list,
        "total": total,
        "covered_count": len(covered_list),
        "by_plugin": by_plugin,
    }
