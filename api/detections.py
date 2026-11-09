"""Detections API -- the rule-level detection catalog and its MITRE coverage.

``GET /detections`` returns every Wazuh rule that has fired in this deployment
(``core.detections``), with its level and MITRE tags, plus a coverage summary
against the full ATT&CK matrix. It answers "¿qué está detectando mi SOC y qué
técnicas quedan sin ninguna regla?" at the rule level -- complementary to the
observed-technique view on the MITRE page.
"""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Request

from api.mitre import _load_matrix
from core.detections import coverage_from_catalog, load_catalog

router = APIRouter()


@router.get("/detections")
async def detections(request: Request) -> dict:
    cache = request.app.state.redis_client
    rules = await load_catalog(cache)

    matrix = _load_matrix()
    techniques = matrix.get("techniques", [])
    total = matrix.get("technique_count", len(techniques))
    names = {t.get("id"): t.get("name") for t in techniques}

    coverage = coverage_from_catalog(rules, total)
    for t in coverage["techniques"]:
        t["name"] = names.get(t["id"])

    return {
        "generated_at": datetime.now(UTC).isoformat(),
        "rules": rules,
        "coverage": coverage,
    }
