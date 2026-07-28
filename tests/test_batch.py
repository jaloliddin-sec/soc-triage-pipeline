import asyncio

from collectors.base import BaseCollector, CollectorResult
from core.pipeline import triage_batch


class StubCollector(BaseCollector):
    name = "stub"

    async def lookup(self, indicator, indicator_type):
        # Deterministic fake score based on indicator so tests can assert
        # on ordering without depending on real network calls.
        score = 90.0 if indicator.startswith("1.") else 5.0
        return CollectorResult(
            source=self.name, indicator=indicator, found=True, confidence_score=score
        )


def test_batch_processes_all_valid_indicators():
    indicators = ["1.2.3.4", "8.8.8.8", "example.com"]
    collectors = [StubCollector()]

    results = asyncio.run(triage_batch(indicators, collectors, max_concurrent=2))

    assert len(results) == 3
    for raw, verdict, err in results:
        assert err is None
        assert verdict is not None


def test_batch_skips_invalid_entries_without_aborting():
    indicators = ["1.2.3.4", "!!!not-valid!!!", "8.8.8.8"]
    collectors = [StubCollector()]

    results = asyncio.run(triage_batch(indicators, collectors, max_concurrent=2))

    valid = [r for r in results if r[1] is not None]
    invalid = [r for r in results if r[1] is None]

    assert len(valid) == 2
    assert len(invalid) == 1
    assert invalid[0][2] is not None  # error message present
