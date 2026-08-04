"""
Command-line interface for the SOC Triage Pipeline.

Usage:
    python cli.py <indicator> [--save report.md]
    python cli.py --batch indicators.txt [--save summary.md]
    python cli.py --cache-stats
    python cli.py --cache-clear

Examples:
    python cli.py 8.8.8.8
    python cli.py evil-domain.com --save report.md --no-cache
    python cli.py --batch iocs.txt --save batch_report.md --concurrency 3
"""

import argparse
import asyncio
import os
import sys

from dotenv import load_dotenv

from collectors.virustotal import VirusTotalCollector
from collectors.abuseipdb import AbuseIPDBCollector
from collectors.otx import OTXCollector
from core.cache import ResultCache, CachedCollector
from core.pipeline import triage_indicator, triage_batch
from core.indicator_utils import InvalidIndicatorError
from reports.generator import generate_markdown_report, generate_batch_summary


def build_collectors(use_cache: bool = True, cache_ttl: int = 6 * 3600) -> list:
    raw_collectors = []

    if vt_key := os.getenv("VIRUSTOTAL_API_KEY"):
        raw_collectors.append(VirusTotalCollector(vt_key))
    if abuse_key := os.getenv("ABUSEIPDB_API_KEY"):
        raw_collectors.append(AbuseIPDBCollector(abuse_key))
    if otx_key := os.getenv("OTX_API_KEY"):
        raw_collectors.append(OTXCollector(otx_key))

    if not raw_collectors:
        print(
            "No API keys found in environment. Copy .env.example to .env "
            "and fill in at least one key.",
            file=sys.stderr,
        )
        sys.exit(1)

    if not use_cache:
        return raw_collectors

    cache = ResultCache(ttl_seconds=cache_ttl)
    return [CachedCollector(c, cache) for c in raw_collectors]


async def run_single(indicator: str, save_path: str | None, use_cache: bool, cache_ttl: int):
    collectors = build_collectors(use_cache, cache_ttl)
    verdict = await triage_indicator(indicator, collectors)
    report = generate_markdown_report(verdict)

    print(report)

    if save_path:
        with open(save_path, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"\n[+] Report saved to {save_path}", file=sys.stderr)


async def run_batch(file_path: str, save_path: str | None, use_cache: bool, cache_ttl: int, concurrency: int):
    if not os.path.isfile(file_path):
        print(f"[!] File not found: {file_path}", file=sys.stderr)
        sys.exit(1)

    with open(file_path, encoding="utf-8") as f:
        indicators = [line.strip() for line in f if line.strip() and not line.startswith("#")]

    if not indicators:
        print("[!] No indicators found in file.", file=sys.stderr)
        sys.exit(1)

    print(f"[*] Triaging {len(indicators)} indicators (concurrency={concurrency})...", file=sys.stderr)

    collectors = build_collectors(use_cache, cache_ttl)
    results = await triage_batch(indicators, collectors, max_concurrent=concurrency)
    summary = generate_batch_summary(results)

    print(summary)

    if save_path:
        with open(save_path, "w", encoding="utf-8") as f:
            f.write(summary)
        print(f"\n[+] Summary saved to {save_path}", file=sys.stderr)


def run_cache_stats():
    cache = ResultCache()
    stats = cache.stats()
    print(f"Cache database : {stats['db_path']}")
    print(f"Total entries  : {stats['total_entries']}")
    print(f"Expired (stale): {stats['expired_entries']}")


def run_cache_clear():
    cache = ResultCache()
    cache.clear()
    print("[+] Cache cleared.")


def main():
    load_dotenv()

    parser = argparse.ArgumentParser(description="SOC Threat Triage Pipeline")
    parser.add_argument("indicator", nargs="?", help="IP, domain, URL, or file hash to triage")
    parser.add_argument("--batch", metavar="FILE", help="Path to a file with one indicator per line")
    parser.add_argument("--save", metavar="FILE", help="Save report/summary to a file")
    parser.add_argument("--no-cache", action="store_true", help="Disable result caching for this run")
    parser.add_argument("--cache-ttl", type=int, default=6 * 3600, help="Cache TTL in seconds (default: 21600 = 6h)")
    parser.add_argument("--concurrency", type=int, default=5, help="Max concurrent lookups in batch mode (default: 5)")
    parser.add_argument("--cache-stats", action="store_true", help="Show cache statistics and exit")
    parser.add_argument("--cache-clear", action="store_true", help="Clear all cached results and exit")
    args = parser.parse_args()

    if args.cache_stats:
        run_cache_stats()
        return
    if args.cache_clear:
        run_cache_clear()
        return

    use_cache = not args.no_cache

    try:
        if args.batch:
            asyncio.run(run_batch(args.batch, args.save, use_cache, args.cache_ttl, args.concurrency))
        elif args.indicator:
            asyncio.run(run_single(args.indicator, args.save, use_cache, args.cache_ttl))
        else:
            parser.error("Provide an indicator, --batch FILE, --cache-stats, or --cache-clear")
    except InvalidIndicatorError as e:
        print(f"[!] Invalid indicator: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
