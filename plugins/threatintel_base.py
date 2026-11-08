"""Shared base for IP-reputation enrichers (AbuseIPDB, VirusTotal, GreyNoise,
OTX...).

Every provider looks up the incident's source IP against an external
reputation API and returns a normalized dict the enrichment agent folds into
``core.models.ThreatIntel``. The common parts live here; each plugin only
says how to call its API and how to read the answer.

A provider runs only when the operator enabled it in the marketplace AND
configured its API key -- with no key, ``enrich`` returns "nothing checked"
rather than calling out. Private/loopback/missing source IPs are skipped: an
internal address has no public reputation.
"""

from __future__ import annotations

import ipaddress
from typing import Any, Optional

import httpx
import structlog

from plugins.base import pick_config

logger = structlog.get_logger()

# What the enrichment agent reads to fold a result into ThreatIntel. A result
# missing these (e.g. nothing checked) is carried on incident.enrichment for
# transparency but contributes no threat_intel.
THREAT_INTEL_KEYS = ("is_malicious", "confidence_score", "source")

EMPTY = {"reputation": None}   # _has_data() == False: not listed as a source


def public_ip(value: Any) -> Optional[str]:
    """The string IP if it is a routable public address, else ``None``.

    Loopback, private (RFC1918), link-local, multicast and reserved ranges
    have no external reputation, so they are not worth an API call.
    """
    text = str(value or "").strip()
    if not text:
        return None
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
        return None
    return str(ip)


class IpReputationEnricher:
    """Base enricher: config handling, the skip rules and the HTTP call.

    Subclasses set ``source`` (display name), ``api_key_field`` (the config
    key the marketplace stores the key under) and implement ``_lookup`` and
    ``_probe``.
    """

    source: str = "threat-intel"
    api_key_field: str = "api_key"
    timeout_field: str = "timeout"

    def __init__(self, api_key: str = "", timeout: int = 10) -> None:
        self.api_key = api_key
        self.timeout = timeout

    # ---- marketplace config ---------------------------------------------
    def reconfigure(self, cfg: dict) -> None:
        self.api_key = str(pick_config(cfg, self.api_key_field, self.api_key) or "")
        try:
            self.timeout = int(pick_config(cfg, self.timeout_field, self.timeout))
        except (TypeError, ValueError):
            pass

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    # ---- enrichment ------------------------------------------------------
    async def enrich(self, incident: Any) -> dict:
        if not self.configured:
            return EMPTY
        ip = public_ip(incident.get("source_ip") if isinstance(incident, dict) else getattr(incident, "source_ip", None))
        if ip is None:
            return EMPTY
        try:
            result = await self._lookup(ip)
        except Exception as exc:  # noqa: BLE001 - the agent fail-soft wraps this too, but say which provider
            logger.warning("threatintel_lookup_failed", source=self.source, error=f"{type(exc).__name__}: {exc}")
            return EMPTY
        if not result:
            return EMPTY
        result.setdefault("source", self.source)
        result.setdefault("indicator", ip)
        return result

    # ---- marketplace "Probar conexión" ----------------------------------
    async def test_connection(self, cfg: dict) -> dict:
        self.reconfigure(cfg)
        if not self.configured:
            return {"success": False, "detail": f"Falta la clave de API de {self.source}."}
        try:
            return await self._probe()
        except httpx.HTTPStatusError as exc:
            code = exc.response.status_code
            reason = "clave inválida o sin permiso" if code in (401, 403) else f"HTTP {code}"
            return {"success": False, "detail": f"{self.source}: {reason}."}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "detail": f"{self.source}: no se pudo conectar ({type(exc).__name__}: {exc})."}

    # ---- per-provider ----------------------------------------------------
    async def _lookup(self, ip: str) -> Optional[dict]:
        raise NotImplementedError

    async def _probe(self) -> dict:
        # Default probe: look up a well-known benign IP; a 200 means the key works.
        await self._lookup("1.1.1.1")
        return {"success": True, "detail": f"{self.source}: clave válida."}

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(timeout=self.timeout)
