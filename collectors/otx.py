"""
AlienVault OTX (Open Threat Exchange) collector.

Supports: ip, domain, hash, url
Docs: https://otx.alienvault.com/api
"""

import httpx
from .base import BaseCollector, CollectorResult

BASE_URL = "https://otx.alienvault.com/api/v1/indicators"

SECTION_MAP = {
    "ip": "IPv4",
    "domain": "domain",
    "hash": "file",
    "url": "url",
}


class OTXCollector(BaseCollector):
    name = "otx"

    def __init__(self, api_key: str, timeout: float = 15.0):
        self.api_key = api_key
        self.timeout = timeout
        self.headers = {"X-OTX-API-KEY": api_key}

    def _section(self, indicator_type: str) -> str:
        if indicator_type not in SECTION_MAP:
            raise ValueError(f"Unsupported indicator_type: {indicator_type}")
        return SECTION_MAP[indicator_type]

    async def lookup(self, indicator: str, indicator_type: str) -> CollectorResult:
        try:
            section = self._section(indicator_type)
            url = f"{BASE_URL}/{section}/{indicator}/general"
            async with httpx.AsyncClient(timeout=self.timeout) as client:
                resp = await client.get(url, headers=self.headers)
            resp.raise_for_status()
            data = resp.json()

            pulse_info = data.get("pulse_info", {})
            pulse_count = pulse_info.get("count", 0)

            confidence = min(pulse_count * 10, 100)

            verdict = "clean"
            if pulse_count >= 5:
                verdict = "malicious"
            elif pulse_count >= 1:
                verdict = "suspicious"

            pulse_names = [p.get("name", "") for p in pulse_info.get("pulses", [])[:5]]

            return CollectorResult(
                source=self.name,
                indicator=indicator,
                found=pulse_count > 0,
                malicious_votes=pulse_count,
                total_votes=pulse_count,
                confidence_score=float(confidence),
                raw_verdict=verdict,
                references=[f"https://otx.alienvault.com/indicator/{section}/{indicator}"]
                + pulse_names,
            )
        except Exception as e:  # noqa: BLE001
            return CollectorResult(
                source=self.name, indicator=indicator, found=False, error=str(e)
            )
