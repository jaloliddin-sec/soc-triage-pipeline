"""
SQLite-backed cache for collector lookups.

Wraps any BaseCollector and transparently caches its results for a
configurable TTL (time-to-live). This exists for two concrete reasons:

1. Free-tier threat-intel APIs are rate-limited (VirusTotal's free tier is
   4 requests/minute) — re-querying the same indicator repeatedly during
   a single investigation, or across a batch run with duplicate
   indicators, wastes quota fast.
2. Threat intel verdicts don't change second-to-second — a 6-hour cache
   window (default) is a reasonable trade-off between freshness and
   quota usage for most SOC triage workflows.
"""

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path

from collectors.base import CollectorResult

DEFAULT_DB_PATH = Path.home() / ".soc_triage_cache.sqlite3"


class ResultCache:
    def __init__(self, db_path: Path = DEFAULT_DB_PATH, ttl_seconds: int = 6 * 3600):
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        self._init_db()

    def _init_db(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS cache (
                    cache_key TEXT PRIMARY KEY,
                    result_json TEXT NOT NULL,
                    cached_at REAL NOT NULL
                )
            """)
            conn.commit()

    @staticmethod
    def _key(source: str, indicator: str) -> str:
        return f"{source}:{indicator.lower()}"

    def get(self, source: str, indicator: str) -> CollectorResult | None:
        key = self._key(source, indicator)
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT result_json, cached_at FROM cache WHERE cache_key = ?", (key,)
            ).fetchone()

        if row is None:
            return None

        result_json, cached_at = row
        if time.time() - cached_at > self.ttl_seconds:
            return None  # expired — treat as a miss, caller will re-fetch and overwrite

        data = json.loads(result_json)
        result = CollectorResult(**data)
        result.from_cache = True
        return result

    def set(self, source: str, indicator: str, result: CollectorResult):
        key = self._key(source, indicator)
        payload = json.dumps(asdict(result))
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO cache (cache_key, result_json, cached_at) VALUES (?, ?, ?)",
                (key, payload, time.time()),
            )
            conn.commit()

    def clear(self):
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("DELETE FROM cache")
            conn.commit()

    def stats(self) -> dict:
        with sqlite3.connect(self.db_path) as conn:
            total = conn.execute("SELECT COUNT(*) FROM cache").fetchone()[0]
            expired_cutoff = time.time() - self.ttl_seconds
            expired = conn.execute(
                "SELECT COUNT(*) FROM cache WHERE cached_at < ?", (expired_cutoff,)
            ).fetchone()[0]
        return {"total_entries": total, "expired_entries": expired, "db_path": str(self.db_path)}


class CachedCollector:
    """
    Wraps a BaseCollector instance with cache-aside lookup behavior:
    check cache first, fall through to the real collector on a miss, then
    populate the cache with the fresh result.
    """

    def __init__(self, collector, cache: ResultCache):
        self._collector = collector
        self._cache = cache
        self.name = collector.name

    def supports(self, indicator_type: str) -> bool:
        return self._collector.supports(indicator_type)

    async def lookup(self, indicator: str, indicator_type: str) -> CollectorResult:
        cached = self._cache.get(self.name, indicator)
        if cached is not None:
            return cached

        result = await self._collector.lookup(indicator, indicator_type)
        if result.error is None:
            self._cache.set(self.name, indicator, result)
        return result
