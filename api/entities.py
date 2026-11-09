"""Entity store API -- the "¿ya vimos esto?" history for an IP/user/host.

Read-only in Phase 1: the store is written by the enrichment agent
(``core.entities.record_incident_entities``); here we only expose what it has
accumulated, for the incident detail's entity block and for a direct lookup.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request

from core.entities import ENTITY_TYPES, get_entity

router = APIRouter()


@router.get("/entities/{etype}/{value:path}")
async def get_entity_history(etype: str, value: str, request: Request) -> dict:
    """Full stored history for one entity.

    ``value`` uses ``:path`` so an IPv6 address or a ``dom\\user`` form survives
    the URL intact. 404 when the type is unknown or nothing has been seen.
    """
    if etype not in ENTITY_TYPES:
        raise HTTPException(status_code=404, detail=f"Unknown entity type: {etype}")
    rec = await get_entity(request.app.state.redis_client, etype, value)
    if not rec:
        raise HTTPException(status_code=404, detail="Entity not seen")
    return rec
