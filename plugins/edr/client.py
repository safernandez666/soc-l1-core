"""Generic EDR host-isolation client.

A deliberately vendor-agnostic isolation action: it POSTs to a configurable
REST endpoint, so at a client deploy you point it at whatever EDR they run
(CrowdStrike, SentinelOne, Microsoft Defender for Endpoint, Harmony, ...) or
at a thin broker in front of it -- the platform keeps zero vendor code. This
complements, it does not replace, the Wazuh active-response path for
``isolate_host`` (``plugins/wazuh/action.py``): both are candidates, and the
action-provider preference decides which runs, the same way AD and Entra share
``disable_user``.

Synchronous (``httpx.Client``) so the action calls it from a worker thread
(``asyncio.to_thread``), matching ``plugins/entra``.

Request shape (what you tune per client):
- ``isolate_url``: the endpoint. If it contains ``{host}`` the host id is
  URL-substituted there; otherwise it is sent in the JSON body under
  ``host_param``.
- ``api_key`` goes in the ``auth_header`` as ``"<auth_prefix><api_key>"``.
- any 2xx is success.
"""

from __future__ import annotations

from urllib.parse import quote

import httpx
from pydantic import BaseModel, ConfigDict, Field


class EdrConfig(BaseModel):
    """Connection settings for a generic EDR isolation endpoint."""

    model_config = ConfigDict(extra="forbid")

    vendor: str = Field(default="EDR")
    isolate_url: str = Field(default="")
    query_url: str = Field(default="")
    api_key: str = Field(default="")
    auth_header: str = Field(default="Authorization")
    auth_prefix: str = Field(default="Bearer ")
    host_param: str = Field(default="host")
    timeout: int = Field(default=15)


def configured(cfg: EdrConfig) -> bool:
    """True when the ISOLATION action can run (isolate_url + api_key)."""
    return bool(cfg.isolate_url and cfg.api_key)


def query_configured(cfg: EdrConfig) -> bool:
    """True when the host-context ENRICHER can run (query_url + api_key)."""
    return bool(cfg.query_url and cfg.api_key)


def query_host(cfg: EdrConfig, host: str) -> dict:
    """Fetch the EDR's context for *host*. Never raises -- a transport error or
    a non-2xx/non-JSON comes back as ``{"error": ...}`` so the enricher degrades
    cleanly. ``query_url`` is tuned per client: if it has ``{host}`` the id is
    URL-substituted, otherwise it travels as the ``host_param`` query string."""
    host = str(host or "").strip()
    if not host or not query_configured(cfg):
        return {}

    url = cfg.query_url
    params: dict | None = None
    if "{host}" in url:
        url = url.replace("{host}", quote(host, safe=""))
    else:
        params = {cfg.host_param: host}
    headers = {cfg.auth_header: f"{cfg.auth_prefix}{cfg.api_key}"}

    try:
        with httpx.Client(timeout=cfg.timeout) as client:
            resp = client.get(url, headers=headers, params=params)
    except Exception as exc:  # noqa: BLE001
        return {"error": f"no se pudo contactar al EDR: {exc.__class__.__name__}"}

    if not (200 <= resp.status_code < 300):
        return {"error": f"el EDR respondió HTTP {resp.status_code}"}
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001
        return {"error": "la respuesta del EDR no es JSON"}
    return data if isinstance(data, dict) else {"data": data}


def isolate(cfg: EdrConfig, host: str) -> dict:
    """Isolate *host* via the configured endpoint. Never raises -- a transport
    error or a non-2xx comes back as ``{ok: False, message}``, the discipline
    the executor expects. ``host`` is whatever identifier the pipeline carries
    for the machine (the Wazuh ``agent_id`` by default; mapped to the EDR's own
    host id at the client if they differ)."""
    host = str(host or "").strip()
    if not host:
        return {"ok": False, "message": "sin identificador de host"}
    if not configured(cfg):
        return {"ok": False, "message": "EDR sin configurar (faltan isolate_url o api_key)"}

    url = cfg.isolate_url
    body: dict | None = None
    if "{host}" in url:
        url = url.replace("{host}", quote(host, safe=""))
    else:
        body = {cfg.host_param: host}
    headers = {cfg.auth_header: f"{cfg.auth_prefix}{cfg.api_key}"}

    try:
        with httpx.Client(timeout=cfg.timeout) as client:
            resp = client.post(url, headers=headers, json=body)
    except Exception as exc:  # noqa: BLE001 -- transport/timeout -> clean failure
        return {"ok": False, "message": f"no se pudo contactar al EDR: {exc.__class__.__name__}: {exc}"}

    ok = 200 <= resp.status_code < 300
    return {
        "ok": ok,
        "status": resp.status_code,
        "message": None if ok else f"el EDR rechazó el aislamiento (HTTP {resp.status_code})",
    }
