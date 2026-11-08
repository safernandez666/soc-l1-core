"""OTX AlienVault enricher: source-IP reputation via Open Threat Exchange.

Counts how many community threat "pulses" reference the IP and surfaces their
tags. Uses the free OTX API (otx.alienvault.com/api/v1)."""

from __future__ import annotations

from typing import Optional

from plugins.threatintel_base import IpReputationEnricher

GENERAL_URL = "https://otx.alienvault.com/api/v1/indicators/IPv4/{ip}/general"


class OTXEnricher(IpReputationEnricher):
    source = "OTX AlienVault"

    async def _lookup(self, ip: str) -> Optional[dict]:
        async with self._client() as client:
            resp = await client.get(GENERAL_URL.format(ip=ip), headers={"X-OTX-API-KEY": self.api_key})
            resp.raise_for_status()
            data = resp.json()
        pulse_info = data.get("pulse_info") or {}
        pulses = pulse_info.get("pulses") or []
        count = int(pulse_info.get("count", len(pulses)) or 0)
        tags: list[str] = []
        for pulse in pulses[:5]:
            tags.extend(pulse.get("tags") or [])
        return {
            # Any community pulse referencing the IP is a signal; more pulses -> higher confidence.
            "is_malicious": count > 0,
            "confidence_score": min(100, count * 12),
            "threat_types": sorted(set(tags))[:6],
            "details": {
                "pulse_count": count,
                "country": data.get("country_name"),
                "asn": data.get("asn"),
                "pulses": [p.get("name") for p in pulses[:5] if p.get("name")],
            },
        }


enricher = OTXEnricher()
