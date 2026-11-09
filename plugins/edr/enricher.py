"""Generic EDR enricher: given the incident's host, pull context from the EDR.

When an EDR detection reaches SOC L1 through Wazuh, the analyst usually wants
more than the single alert -- "what else does the EDR know about this machine?".
This enricher asks the EDR's own API for that host's context (isolation/health
state, risk, last seen, recent detections) and folds it into the incident, so
it shows in the detail and the report. Vendor-agnostic and configurable, same
as the isolation action: you point ``query_url`` at the client's EDR (or a
broker) at deploy time.

Shares the EDR plugin's config; the enricher runs whenever ``query_url`` +
``api_key`` are set, independently of whether isolation is configured.
"""

from __future__ import annotations

import asyncio
from typing import Any, Optional

import plugins.edr.client as edr_client
from plugins.edr.client import EdrConfig, query_configured
from plugins.edr.config import edr_config_from_env, merge_edr_config


def host_from_incident(incident: Any) -> str:
    """The machine to ask the EDR about: the Wazuh agent/host on the incident."""
    for key in ("agent_name", "hostname", "host", "agent_id"):
        value = getattr(incident, key, None) if not isinstance(incident, dict) else incident.get(key)
        if value:
            return str(value).strip()
    return ""


# Common field names across EDRs, mapped to a normalized shape for display. The
# raw response is kept too, so a client whose schema differs still sees it.
_FIELD_ALIASES = {
    "status": ("status", "isolation_status", "containment_status", "state", "health"),
    "risk": ("risk", "risk_score", "riskScore", "severity", "risk_level"),
    "last_seen": ("last_seen", "lastSeen", "last_seen_at", "lastContact", "last_contact"),
    "os": ("os", "platform", "operating_system", "osVersion"),
}
_DETECTION_KEYS = ("detections", "alerts", "recent_detections", "incidents")


def summarize_host(raw: dict) -> dict:
    """Pick the common host-context fields out of an EDR response (best-effort)."""
    out: dict = {}
    if not isinstance(raw, dict):
        return out
    for norm, aliases in _FIELD_ALIASES.items():
        for alias in aliases:
            if raw.get(alias) is not None:
                out[norm] = raw[alias]
                break
    for key in _DETECTION_KEYS:
        value = raw.get(key)
        if value is not None:
            out["detections"] = len(value) if isinstance(value, (list, dict)) else value
            break
    return out


class EdrEnricherPlugin:
    """Fetches the incident host's context from the configured EDR."""

    def __init__(self, cfg: Optional[EdrConfig] = None) -> None:
        self._cfg = cfg or edr_config_from_env()

    def reconfigure(self, cfg: dict) -> None:
        self._cfg = merge_edr_config(cfg, self._cfg)

    async def test_connection(self, cfg: dict) -> dict:
        """Confirm the enricher is configured WITHOUT calling the EDR (a real
        query would need a host to look up). The lookup is exercised the first
        time an incident with a host is enriched."""
        candidate = merge_edr_config(cfg, edr_config_from_env())
        if not query_configured(candidate):
            missing = [n for n, v in (("query_url", candidate.query_url), ("api_key", candidate.api_key)) if not v]
            return {"success": False, "tested": True,
                    "detail": f"Falta configurar para traer contexto del EDR: {', '.join(missing)}."}
        return {"success": True, "tested": True,
                "detail": f"EDR '{candidate.vendor}' listo para enriquecer contexto de host ({candidate.query_url})."}

    async def enrich(self, incident: Any) -> dict:
        host = host_from_incident(incident)
        if not host or not query_configured(self._cfg):
            return {}
        raw = await asyncio.to_thread(edr_client.query_host, self._cfg, host)
        if not raw:
            return {}
        if raw.get("error"):
            return {"edr_host": {"host": host, "vendor": self._cfg.vendor, "error": raw["error"]}}
        return {"edr_host": {"host": host, "vendor": self._cfg.vendor, **summarize_host(raw)}}


enricher = EdrEnricherPlugin()
