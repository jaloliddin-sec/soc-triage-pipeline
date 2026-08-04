"""
AbuseIPDB collector.

Supports: ip only
Docs: https://docs.abuseipdb.com/
"""

import httpx
from .base import BaseCollector, CollectorResult

BASE_URL = "https://api.abuseipdb.com/api/v2/check"


class AbuseIPDBCollector(BaseCollector):
    name = "abuseipdb"

    def __init__(self, api_key: str, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout
        self.headers = {"Key": api_key, "Accept": "application/json"}

    def supports(self, indicator_type: str) -> bool:
        return indicator_type == "ip"

    async def lookup(self, indicator: str, indicator_type: str) -> CollectorResult:
        if not self.supports(indicator_type):
            return CollectorResult(
                source=self.name, indicator=indicator, found=False,
                error="indicator_type not supported by AbuseIPDB",
            )
        try:
            params = {"ipAddress": indicator, "maxAgeInDays": 90, "verbose": ""}
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(BASE_URL, headers=self.headers, params=params)
            resp.raise_for_status()
            data = resp.json().get("data", {})

            score = data.get("abuseConfidenceScore", 0)
            total_reports = data.get("totalReports", 0)

            verdict = "clean"
            if score >= 75:
                verdict = "malicious"
            elif score >= 25:
                verdict = "suspicious"

            return CollectorResult(
                source=self.name,
                indicator=indicator,
                found=total_reports > 0,
                malicious_votes=total_reports,
                total_votes=total_reports,
                confidence_score=float(score),
                raw_verdict=verdict,
                references=[f"https://www.abuseipdb.com/check/{indicator}"],
            )
        except Exception as e:  # noqa: BLE001
            return CollectorResult(
                source=self.name, indicator=indicator, found=False, error=str(e)
            )
