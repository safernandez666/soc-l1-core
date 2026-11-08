"""VirusTotal enricher: source-IP reputation via the VT v3 API.

API handling (endpoint, ``malicious > 2`` threshold, score and fields) ported
from the proven soc-albanesi ``VirusTotalClient``; wrapped here in the Core
plugin shape so it is enabled/configured from the marketplace.
"""

from __future__ import annotations

from typing import Optional

from plugins.threatintel_base import IpReputationEnricher

IP_URL = "https://www.virustotal.com/api/v3/ip_addresses/{ip}"


class VirusTotalEnricher(IpReputationEnricher):
    source = "VirusTotal"

    async def _lookup(self, ip: str) -> Optional[dict]:
        async with self._client() as client:
            resp = await client.get(IP_URL.format(ip=ip), headers={"x-apikey": self.api_key})
            resp.raise_for_status()
            attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        total = sum(int(v or 0) for v in stats.values())
        score = int((malicious / total) * 100) if total else 0
        return {
            # >2 engines (not 1) to avoid a single-engine false positive, as in soc-albanesi.
            "is_malicious": malicious > 2,
            "confidence_score": min(score, 100),
            "threat_types": [f"{malicious}/{total} motores lo marcaron"] if malicious else [],
            "details": {
                "reputation": attrs.get("reputation"),
                "country": attrs.get("country"),
                "as_owner": attrs.get("as_owner"),
                "stats": stats,
            },
        }


enricher = VirusTotalEnricher()
