import asyncio
import tempfile
from pathlib import Path

import pytest

from collectors.base import BaseCollector, CollectorResult
from core.cache import ResultCache, CachedCollector


class FakeCollector(BaseCollector):
    """A collector stub that counts how many times it's actually called,
    so tests can verify the cache is preventing redundant lookups."""
    name = "fake"

    def __init__(self):
        self.call_count = 0

    async def lookup(self, indicator, indicator_type):
        self.call_count += 1
        return CollectorResult(
            source=self.name, indicator=indicator, found=True, confidence_score=42.0
        )


@pytest.fixture
def temp_cache():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "test_cache.sqlite3"
        yield ResultCache(db_path=db_path, ttl_seconds=3600)


def test_cache_miss_then_hit(temp_cache):
    cache = temp_cache
    assert cache.get("fake", "1.2.3.4") is None

    result = CollectorResult(source="fake", indicator="1.2.3.4", found=True, confidence_score=42.0)
    cache.set("fake", "1.2.3.4", result)

    cached = cache.get("fake", "1.2.3.4")
    assert cached is not None
    assert cached.confidence_score == 42.0
    assert cached.from_cache is True


def test_cache_expiry(temp_cache):
    cache = ResultCache(db_path=temp_cache.db_path, ttl_seconds=0)  # expires immediately
    result = CollectorResult(source="fake", indicator="1.2.3.4", found=True, confidence_score=42.0)
    cache.set("fake", "1.2.3.4", result)

    import time
    time.sleep(0.01)
    assert cache.get("fake", "1.2.3.4") is None  # expired, treated as miss


def test_cached_collector_avoids_duplicate_calls(temp_cache):
    fake = FakeCollector()
    cached_collector = CachedCollector(fake, temp_cache)

    async def run():
        r1 = await cached_collector.lookup("8.8.8.8", "ip")
        r2 = await cached_collector.lookup("8.8.8.8", "ip")
        return r1, r2

    r1, r2 = asyncio.run(run())

    assert fake.call_count == 1  # second lookup served from cache, not the real collector
    assert r1.from_cache is False
    assert r2.from_cache is True
    assert r1.confidence_score == r2.confidence_score


def test_cache_key_is_case_insensitive(temp_cache):
    cache = temp_cache
    result = CollectorResult(source="fake", indicator="EXAMPLE.COM", found=True, confidence_score=10.0)
    cache.set("fake", "EXAMPLE.COM", result)

    assert cache.get("fake", "example.com") is not None
