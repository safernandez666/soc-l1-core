"""GreyNoise enricher: is the source IP mass-scanning the internet (noise) or
targeted? Uses the free Community API (api.greynoise.io/v3/community)."""

from __future__ import annotations

from typing import Optional

from plugins.threatintel_base import IpReputationEnricher

COMMUNITY_URL = "https://api.greynoise.io/v3/community/{ip}"
# Community classification -> a confidence number for the aggregate.
_SCORE = {"malicious": 85, "suspicious": 60, "unknown": 30, "benign": 0}


class GreyNoiseEnricher(IpReputationEnricher):
    source = "GreyNoise"

    async def _lookup(self, ip: str) -> Optional[dict]:
        async with self._client() as client:
            resp = await client.get(
                COMMUNITY_URL.format(ip=ip),
                headers={"key": self.api_key, "Accept": "application/json"},
            )
            # 404 = the IP has not been observed scanning: not noise, not a finding.
            if resp.status_code == 404:
                return {"is_malicious": False, "confidence_score": 0, "threat_types": [],
                        "details": {"seen": False}}
            resp.raise_for_status()
            data = resp.json()
        classification = str(data.get("classification") or "unknown").lower()
        name = data.get("name")
        threat_types = []
        if data.get("noise"):
            threat_types.append("internet_scanner")
        if data.get("riot"):
            threat_types.append("common_business_service")
        if name and name.lower() not in ("unknown", ""):
            threat_types.append(name)
        return {
            "is_malicious": classification == "malicious",
            "confidence_score": _SCORE.get(classification, 30),
            "threat_types": threat_types,
            "details": {
                "classification": classification,
                "noise": data.get("noise"),
                "riot": data.get("riot"),
                "name": name,
                "last_seen": data.get("last_seen"),
            },
        }


enricher = GreyNoiseEnricher()
