<div align="center">

```
  ____  ___   ____   _____     _
 / ___|/ _ \ / ___| |_   _| __(_) __ _  __ _  ___
 \___ \| | | | |     | || '__| |/ _` |/ _` |/ _ \
  ___) | |_| | |___  | || |  | | (_| | (_| |  __/
 |____/ \___/ \____| |_||_|  |_|\__,_|\__, |\___|
                                       |___/
       PIPELINE
```

**A multi-source threat intel enrichment and risk-scoring CLI — aggregates VirusTotal, AbuseIPDB, and OTX into a single weighted verdict with MITRE ATT&CK-mapped guidance, SQLite caching, and batch triage for whole IOC lists.**

[![Tests](https://github.com/jaloliddin-sec/soc-triage-pipeline/actions/workflows/tests.yml/badge.svg)](https://github.com/jaloliddin-sec/soc-triage-pipeline/actions/workflows/tests.yml)
[![Python](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

</div>

---

## Table of Contents

- [Overview](#overview)
- [Why this exists](#why-this-exists)
- [Features](#features)
- [Architecture](#architecture)
- [Setup](#setup)
- [Usage](#usage)
- [Examples](#examples)
- [Caching](#caching)
- [Design decisions](#design-decisions-worth-knowing)
- [Known limitations](#known-limitations)
- [Project structure](#project-structure)
- [Roadmap](#roadmap)
- [License](#license)

## Overview

**SOC Triage Pipeline** takes an IP, domain, URL, or file hash — or a whole
file of them — and queries multiple threat intelligence sources in
parallel, normalizes their disagreeing verdicts into one weighted risk
score, suggests MITRE ATT&CK follow-up steps, and produces an
analyst-ready Markdown report. Results are cached locally to avoid
burning through free-tier API quota on repeat lookups.

## Why this exists

During triage, an analyst rarely trusts a single source. Checking an
indicator against VirusTotal, AbuseIPDB, and OTX separately, then
mentally weighing the results, is slow and inconsistent under alert
fatigue — and doing it one-by-one for a 200-line IOC export from a SIEM
is worse. This tool automates the correlation step and scales it to
batches, while respecting the rate limits of free-tier APIs via caching.

## Features

- **Parallel multi-source lookups** — VirusTotal, AbuseIPDB, and OTX are
  queried concurrently with `asyncio`, not sequentially.
- **Weighted risk scoring** — sources are weighted by reliability rather
  than averaged naively (see [Design decisions](#design-decisions-worth-knowing)).
- **Batch mode** — triage an entire file of indicators at once, with
  bounded concurrency, producing a single sorted summary report instead
  of running the tool N times by hand.
- **SQLite result caching** — repeat lookups within a configurable TTL
  (default 6h) are served from a local cache instead of re-hitting
  rate-limited APIs.
- **MITRE ATT&CK mapping** — high/critical verdicts come with concrete
  technique IDs and what to check next, not just a bare score.
- **Input validation** — every indicator is classified and validated
  before it touches an external API, rejecting malformed input by
  default rather than silently passing it through.
- **Graceful degradation** — if one API errors out or a key is missing,
  scoring still proceeds using whatever sources responded.
- **CI-tested** — 18 unit tests covering validation, scoring, caching,
  and batch processing, run automatically on every push via GitHub
  Actions across Python 3.10–3.12.

## Architecture

```
Single indicator                    Batch file (one per line)
        │                                    │
        ▼                                    ▼
 indicator_utils.py            core/pipeline.py: triage_batch()
 (validate & classify)          (bounded concurrency, per-line
        │                        error isolation)
        ▼                                    │
 core/pipeline.py: triage_indicator()  ◄──────┘
        │
        ▼
 core/cache.py: CachedCollector  ──►  cache hit?  ──► return cached result
        │  (cache miss)
        ▼
   ┌────┼─────────────┬─────────────┐
   ▼    ▼              ▼
 VirusTotal        AbuseIPDB       OTX
   │    │              │
   └────┴──────────────┴─────────────┘
        │
        ▼
 core/risk_engine.py  ──►  weighted score + risk level + MITRE hints
        │
        ▼
 reports/generator.py  ──►  Markdown report (single) or summary (batch)
```

## Setup

```bash
git clone https://github.com/jaloliddin-sec/soc-triage-pipeline.git
cd soc-triage-pipeline
pip install -r requirements.txt
cp .env.example .env
# fill in at least one API key in .env
```

Free-tier API keys:
- [VirusTotal](https://www.virustotal.com/gui/join-us) — 4 req/min
- [AbuseIPDB](https://www.abuseipdb.com/register) — 1000 req/day
- [AlienVault OTX](https://otx.alienvault.com/) — no hard personal-use limit

**New to this project?** See [SETUP.md](SETUP.md) for a full walkthrough —
exactly where to get each API key, how to configure `.env` step by step,
why `.env` must never be committed (and how `.gitignore` protects it),
and a guided first run with troubleshooting for common errors.

## Usage

```
usage: cli.py [-h] [--batch FILE] [--save FILE] [--no-cache]
               [--cache-ttl SECONDS] [--concurrency N]
               [--cache-stats] [--cache-clear]
               [indicator]

  indicator            IP, domain, URL, or file hash to triage
  --batch FILE         Path to a file with one indicator per line
  --save FILE          Save report/summary to a file
  --no-cache           Disable result caching for this run
  --cache-ttl SECONDS  Cache TTL in seconds (default: 21600 = 6h)
  --concurrency N      Max concurrent lookups in batch mode (default: 5)
  --cache-stats        Show cache statistics and exit
  --cache-clear        Clear all cached results and exit
```

## Examples

**Single indicator:**
```bash
python3 cli.py 185.220.101.1
python3 cli.py evil-domain-example.com --save report.md
```

**Batch triage of a whole IOC list** (see `sample_iocs.txt` for the expected format):
```bash
python3 cli.py --batch sample_iocs.txt --save batch_report.md --concurrency 3
```

**Cache management:**
```bash
python3 cli.py --cache-stats
python3 cli.py --cache-clear
python3 cli.py 8.8.8.8 --no-cache          # force a fresh lookup
python3 cli.py 8.8.8.8 --cache-ttl 3600    # 1-hour freshness window instead of 6h
```

**Sample batch output:**
```
# Batch Triage Summary

**Total indicators submitted:** 4
**Successfully triaged:** 3
**Skipped (invalid input):** 1

## Risk Level Breakdown
| Level | Count |
|---|---|
| 🔴 CRITICAL | 1 |
| 🔵 LOW | 2 |

## Indicators (sorted by risk score, highest first)
| Indicator | Type | Score | Level |
|---|---|---|---|
| `185.220.101.1` | ip | 85.0 | 🔴 CRITICAL |
| `8.8.8.8` | ip | 2.0 | 🔵 LOW |
| `example.com` | domain | 2.0 | 🔵 LOW |

## Skipped Entries
| Input | Reason |
|---|---|
| `garbage!!!input` | Could not classify indicator |
```

## Caching

Results are cached in a local SQLite database (`~/.soc_triage_cache.sqlite3`
by default) keyed by `source:indicator`. This matters most in batch mode:
if the same IP shows up 40 times across a SIEM export, it's queried once
and served from cache for the other 39 — critical on VirusTotal's 4
requests/minute free tier. Cached entries expire after the configured TTL
(default 6 hours) and are treated as a cache miss, triggering a fresh
lookup that overwrites the stale entry.

## Design decisions worth knowing

- **Why weighted scoring instead of a simple average?** Different sources
  have different reliability profiles — VirusTotal aggregates 70+ AV
  engines while AbuseIPDB is a single report-based feed. Averaging them
  equally would let a noisy source skew the result. Weights live in
  `SOURCE_WEIGHTS` in `core/risk_engine.py`.
- **Why SQLite for caching instead of an in-memory dict?** The cache
  needs to survive between separate CLI invocations — an in-memory cache
  would reset every run, defeating the point for a CLI tool used
  repeatedly throughout a shift. SQLite is zero-config and ships with
  Python.
- **Why bound batch concurrency instead of firing everything at once?**
  Free-tier APIs have real rate limits (VirusTotal: 4/min). Unbounded
  concurrency on a 200-indicator batch would just produce a wall of HTTP
  429 errors. `--concurrency` defaults to 5 and is tunable.
- **Why isolate errors per-indicator in batch mode instead of failing the
  whole batch?** A single malformed line in a 500-line SIEM export
  shouldn't block triage of the other 499 — invalid entries are
  collected and reported separately instead.

## Known limitations

- **Cache staleness window.** A 6-hour-old cached "clean" verdict could
  be wrong if the indicator was weaponized in the last few hours —
  `--no-cache` or a shorter `--cache-ttl` trades quota for freshness when
  that matters.
- **No persistence of batch history.** Each batch run is independent;
  there's no run-over-run diffing to highlight newly-appeared high-risk
  indicators versus ones already seen in a prior run.
- **MITRE mapping is heuristic, not definitive** — see the hints as
  "investigate this next," not confirmed technique attribution.

## Project structure

```
soc-triage-pipeline/
├── .github/workflows/tests.yml   # CI: runs pytest on every push
├── collectors/                   # One module per threat-intel source
│   ├── base.py
│   ├── virustotal.py
│   ├── abuseipdb.py
│   └── otx.py
├── core/
│   ├── indicator_utils.py        # Validation & classification
│   ├── risk_engine.py            # Weighted scoring + MITRE mapping
│   ├── cache.py                  # SQLite result cache
│   └── pipeline.py               # Single + batch orchestration
├── reports/
│   └── generator.py              # Markdown report + batch summary generation
├── tests/                        # 18 tests: validation, scoring, cache, batch
├── cli.py
├── sample_iocs.txt               # Example batch input
├── requirements.txt
└── .env.example
```

## Roadmap

- [ ] Shodan collector for exposed-service context on IPs
- [ ] Run-over-run batch diffing (highlight newly-appeared risks)
- [ ] PDF export option for single reports

## License

MIT
