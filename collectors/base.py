"""
Base collector interface.

Every threat-intel source (VirusTotal, AbuseIPDB, OTX, ...) implements this
interface so the risk engine can treat them uniformly, regardless of the
underlying API's response shape.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class CollectorResult:
    """Normalized result returned by every collector."""
    source: str
    indicator: str
    found: bool
    malicious_votes: int = 0
    total_votes: int = 0
    confidence_score: float = 0.0   # 0-100, source-specific meaning normalized
    raw_verdict: Optional[str] = None
    references: list = field(default_factory=list)
    error: Optional[str] = None
    from_cache: bool = False


class BaseCollector(ABC):
    """Abstract base class for a threat intelligence source."""

    name: str = "base"

    @abstractmethod
    async def lookup(self, indicator: str, indicator_type: str) -> CollectorResult:
        """
        Query the source for a given indicator.

        indicator_type is one of: "ip", "domain", "url", "hash"
        """
        raise NotImplementedError

    def supports(self, indicator_type: str) -> bool:
        """Override if a collector only supports certain indicator types."""
        return True
