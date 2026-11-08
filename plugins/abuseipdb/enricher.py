"""AbuseIPDB enricher: source-IP reputation via api.abuseipdb.com.

API handling (endpoint, params, 25-score threshold, fields) ported from the
proven soc-albanesi ``AbuseIPDBClient``; wrapped here in the Core plugin shape
so it is enabled/configured from the marketplace and folded into ThreatIntel.
"""

from __future__ import annotations

from typing import Optional

from plugins.base import pick_config
from plugins.threatintel_base import IpReputationEnricher

CHECK_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBEnricher(IpReputationEnricher):
    source = "AbuseIPDB"

    def __init__(self, api_key: str = "", timeout: int = 10, min_score: int = 25) -> None:
        super().__init__(api_key, timeout)
        self.min_score = min_score

    def reconfigure(self, cfg: dict) -> None:
        super().reconfigure(cfg)
        try:
            self.min_score = int(pick_config(cfg, "min_score", self.min_score))
        except (TypeError, ValueError):
            pass

    async def _lookup(self, ip: str) -> Optional[dict]:
        async with self._client() as client:
            resp = await client.get(
                CHECK_URL,
                params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
                headers={"Key": self.api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
        score = int(data.get("abuseConfidenceScore", 0) or 0)
        threat_types = []
        if data.get("isTor"):
            threat_types.append("tor_exit_node")
        if data.get("isWhitelisted"):
            threat_types.append("whitelisted")
        if data.get("totalReports"):
            threat_types.append(f"reports:{data.get('totalReports')}")
        return {
            "is_malicious": score >= self.min_score,
            "confidence_score": min(score, 100),
            "threat_types": threat_types,
            "details": {
                "country": data.get("countryCode"),
                "usage_type": data.get("usageType"),
                "isp": data.get("isp"),
                "domain": data.get("domain"),
                "total_reports": data.get("totalReports", 0),
                "distinct_users": data.get("numDistinctUsers", 0),
                "last_reported": data.get("lastReportedAt"),
            },
        }


enricher = AbuseIPDBEnricher()
