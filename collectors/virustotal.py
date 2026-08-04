"""
VirusTotal collector.

Supports: ip, domain, url, hash
Docs: https://docs.virustotal.com/reference/overview
"""

import base64
import httpx
from .base import BaseCollector, CollectorResult

BASE_URL = "https://www.virustotal.com/api/v3"


class VirusTotalCollector(BaseCollector):
    name = "virustotal"

    def __init__(self, api_key: str, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout
        self.headers = {"x-apikey": api_key}

    def _endpoint(self, indicator: str, indicator_type: str) -> str:
        if indicator_type == "ip":
            return f"{BASE_URL}/ip_addresses/{indicator}"
        if indicator_type == "domain":
            return f"{BASE_URL}/domains/{indicator}"
        if indicator_type == "hash":
            return f"{BASE_URL}/files/{indicator}"
        if indicator_type == "url":
            url_id = base64.urlsafe_b64encode(indicator.encode()).decode().strip("=")
            return f"{BASE_URL}/urls/{url_id}"
        raise ValueError(f"Unsupported indicator_type: {indicator_type}")

    async def lookup(self, indicator: str, indicator_type: str) -> CollectorResult:
        try:
            url = self._endpoint(indicator, indicator_type)
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers=self.headers)

            if resp.status_code == 404:
                return CollectorResult(
                    source=self.name, indicator=indicator, found=False
                )
            resp.raise_for_status()
            data = resp.json()

            stats = (
                data.get("data", {})
                .get("attributes", {})
                .get("last_analysis_stats", {})
            )
            malicious = stats.get("malicious", 0)
            suspicious = stats.get("suspicious", 0)
            harmless = stats.get("harmless", 0)
            undetected = stats.get("undetected", 0)
            total = malicious + suspicious + harmless + undetected

            confidence = 0.0
            if total > 0:
                confidence = round(((malicious + suspicious * 0.5) / total) * 100, 2)

            verdict = "clean"
            if malicious > 0:
                verdict = "malicious"
            elif suspicious > 0:
                verdict = "suspicious"

            return CollectorResult(
                source=self.name,
                indicator=indicator,
                found=True,
                malicious_votes=malicious + suspicious,
                total_votes=total,
                confidence_score=confidence,
                raw_verdict=verdict,
                references=[f"https://www.virustotal.com/gui/search/{indicator}"],
            )

        except httpx.HTTPStatusError as e:
            return CollectorResult(
                source=self.name, indicator=indicator, found=False,
                error=f"HTTP {e.response.status_code}",
            )
        except Exception as e:  # noqa: BLE001
            return CollectorResult(
                source=self.name, indicator=indicator, found=False, error=str(e)
            )
