"""Client branding -- a client's own name/logo, shown instead of a code
change per deployment.

``GET /auth/branding``     org_name + logo_url, no secrets -- safe to call
                            unauthenticated (same precedent as
                            ``GET /auth/config``): the login page, and
                            ``sidebar.js`` on every authenticated page
                            regardless of role, need this before/without an
                            admin session.
``POST /settings/branding`` admin-only save (the ``/settings`` prefix is
                            already admin-gated in ``api/main.py``), stored
                            under the ``branding`` runtime_config key
                            (``api/plugin_state.BRANDING_KEY``).

The SOC L1 mark is never replaced, only accompanied: the sidebar, the login
page and reports keep showing it exactly as the notify plugin's own
``brand_logo_url`` already does for email -- this just makes the same
client mark show up everywhere else too, from one place, instead of being
scoped to email alone.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException, Request

from api.plugin_state import BRANDING_KEY

router = APIRouter()


async def stored_branding(config_service: Any) -> dict:
    stored = await config_service.get(BRANDING_KEY, default={}) or {}
    return {
        "org_name": str(stored.get("org_name") or ""),
        "logo_url": str(stored.get("logo_url") or ""),
    }


@router.get("/auth/branding")
async def get_branding(request: Request) -> dict:
    return await stored_branding(request.app.state.config_service)


@router.post("/settings/branding")
async def save_branding(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - garbled/empty body
        body = None
    if not isinstance(body, dict):
        raise HTTPException(status_code=400, detail="Body must be a JSON object")
    org_name = str(body.get("org_name") or "").strip()
    logo_url = str(body.get("logo_url") or "").strip()
    if logo_url and not (logo_url.startswith("http://") or logo_url.startswith("https://")):
        raise HTTPException(status_code=400, detail="logo_url debe ser una URL pública http(s)")
    value = {"org_name": org_name, "logo_url": logo_url}
    user = getattr(request.state, "user", None) or {}
    await request.app.state.config_service.set(
        BRANDING_KEY, value, updated_by=str(user.get("username") or "ui")
    )
    return {"saved": True, **value}
