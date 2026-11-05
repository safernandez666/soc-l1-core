"""MITRE ATT&CK coverage API.

``GET /mitre/coverage`` -- computed purely from ENABLED plugins' manifests
against the static reference matrix in ``data/mitre_attack_matrix.json``.
Never hardcodes a plugin id or technique: adding a new plugin with its own
``mitre_techniques`` list in its manifest changes this endpoint's output
automatically, with zero changes to this file.

The computation itself lives in ``compute_mitre_coverage`` below, factored
out of the route so ``api/dashboard.py``'s "Cobertura MITRE" KPI can call
the exact same logic (import + call) instead of duplicating it -- see that
module's docstring.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Request

from api.plugin_state import is_plugin_enabled

router = APIRouter()

_MATRIX_PATH = Path(__file__).resolve().parent.parent / "data" / "mitre_attack_matrix.json"


def _load_matrix() -> dict:
    with _MATRIX_PATH.open() as handle:
        return json.load(handle)


async def compute_mitre_coverage(registry: dict, config_service: Any) -> dict:
    """Shared computation behind ``GET /mitre/coverage`` -- see module docstring."""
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


@router.get("/mitre/coverage")
async def mitre_coverage(request: Request) -> dict:
    return await compute_mitre_coverage(request.app.state.plugin_registry, request.app.state.config_service)


@router.get("/mitre/matrix")
async def mitre_matrix() -> dict:
    """Serve the static MITRE ATT&CK reference matrix (id/name/tactics for
    every technique in ``data/mitre_attack_matrix.json``) as-is.

    This exists so the frontend (``api/static/mitre.html``) can look up a
    technique's human-readable name/tactics client-side, without the
    ``/mitre/coverage`` response's shape changing (several existing tests
    and ``api/dashboard.py``'s KPI assert/consume that response as bare
    technique-id strings) and without hand-duplicating the id->name mapping
    in frontend JS -- this file's matrix stays the single source of truth.
    """
    return _load_matrix()
