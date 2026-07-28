"""
Orchestrates: indicator validation -> parallel collector lookups -> risk scoring.

Supports both single-indicator triage and concurrent batch triage of many
indicators at once (e.g. a list exported from a SIEM).
"""

import asyncio
from core.indicator_utils import detect_indicator_type, InvalidIndicatorError
from core.risk_engine import compute_risk, TriageVerdict


async def triage_indicator(raw_indicator: str, collectors: list) -> TriageVerdict:
    """
    raw_indicator: user-supplied string (IP, domain, URL, or hash)
    collectors: list of BaseCollector (or CachedCollector) instances to query
    """
    indicator_type = detect_indicator_type(raw_indicator)
    value = raw_indicator.strip()

    applicable = [c for c in collectors if c.supports(indicator_type)]

    tasks = [c.lookup(value, indicator_type) for c in applicable]
    results = await asyncio.gather(*tasks)

    return compute_risk(value, indicator_type, list(results))


async def triage_batch(indicators: list, collectors: list, max_concurrent: int = 5) -> list:
    """
    Triages many indicators concurrently, bounded by max_concurrent to
    avoid hammering rate-limited APIs. Invalid indicators are skipped
    with a note rather than aborting the whole batch — one bad line in a
    SIEM export shouldn't stop the other 500 from being processed.

    Returns a list of (raw_indicator, TriageVerdict | None, error | None)
    tuples, preserving input order.
    """
    semaphore = asyncio.Semaphore(max_concurrent)

    async def _bounded_triage(raw_indicator: str):
        async with semaphore:
            try:
                verdict = await triage_indicator(raw_indicator, collectors)
                return (raw_indicator, verdict, None)
            except InvalidIndicatorError as e:
                return (raw_indicator, None, str(e))

    tasks = [_bounded_triage(ind) for ind in indicators]
    return await asyncio.gather(*tasks)
