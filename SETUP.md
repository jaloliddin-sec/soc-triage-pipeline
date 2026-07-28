# Getting Started Guide

This guide walks through everything needed to run SOC Triage Pipeline from
zero — what the tool actually does, how to get the API keys it needs, how
to keep those keys safe, and how to run your first triage. No prior
familiarity with the project is assumed.

## Table of Contents

- [What this program does](#what-this-program-does)
- [Prerequisites](#prerequisites)
- [Step 1: Clone and install](#step-1-clone-and-install)
- [Step 2: Get your API keys](#step-2-get-your-api-keys)
- [Step 3: Configure `.env`](#step-3-configure-env)
- [Why `.env` must never be shared or committed](#why-env-must-never-be-shared-or-committed)
- [Step 4: Run your first triage](#step-4-run-your-first-triage)
- [Step 5: Try batch mode](#step-5-try-batch-mode)
- [Troubleshooting](#troubleshooting)
- [FAQ](#faq)

## What this program does

In plain terms: you give this tool an IP address, a domain, a URL, or a
file hash (an "indicator"), and it checks that indicator against three
different online threat-intelligence services at once — **VirusTotal**,
**AbuseIPDB**, and **AlienVault OTX**. Each of those services has its own
opinion on whether the indicator looks malicious. The tool combines those
opinions into a single 0–100 risk score, tells you which MITRE ATT&CK
techniques might be relevant if the score is high, and writes it all out
as a clean report.

It can also do this for a whole list of indicators at once (**batch
mode**) — useful if you've exported, say, 50 suspicious IPs from a SIEM
and want them all triaged in one go instead of running the tool 50 times
by hand.

Results are cached locally so that checking the same indicator twice
within a few hours doesn't waste your API quota on a repeat lookup.

## Prerequisites

- Python 3.10 or newer (`python3 --version` to check)
- `pip` (comes with Python)
- A terminal
- Internet access (the tool makes live API calls)

## Step 1: Clone and install

```bash
git clone https://github.com/jaloliddin-sec/soc-triage-pipeline.git
cd soc-triage-pipeline
pip install -r requirements.txt --break-system-packages
```

(Drop `--break-system-packages` if you're using a virtual environment —
in that case, create and activate one first: `python3 -m venv venv &&
source venv/bin/activate`.)

## Step 2: Get your API keys

You don't need all three — the tool works fine with just one, and skips
any source whose key is missing. More sources = a more reliable combined
score, so getting all three is worth the five minutes it takes.

### VirusTotal (recommended first — broadest coverage)

1. Go to [virustotal.com/gui/join-us](https://www.virustotal.com/gui/join-us)
   and create a free account.
2. Once logged in, click your profile icon (top right) → **API Key**.
3. Copy the key shown there.
4. Free tier limit: **4 requests/minute, 500/day** — plenty for manual
   triage, tight for large batches (the built-in cache helps a lot here).

### AbuseIPDB (IP reputation, community-reported abuse)

1. Go to [abuseipdb.com/register](https://www.abuseipdb.com/register)
   and create a free account.
2. Go to **Account** → **API** in the dashboard.
3. Click **Create Key**, give it any name, copy the key.
4. Free tier limit: **1,000 requests/day**.

### AlienVault OTX (community threat intelligence pulses)

1. Go to [otx.alienvault.com](https://otx.alienvault.com/) and sign up.
2. Click your username (top right) → **Settings**.
3. Your **OTX Key** is shown directly on that page — no separate
   generation step needed.
4. No hard rate limit for personal-scale use.

## Step 3: Configure `.env`

The project ships an `.env.example` template with placeholder values.
Copy it to a real `.env` file and fill in the keys you got above:

```bash
cp .env.example .env
nano .env    # or any text editor
```

It should end up looking like this (with your real keys instead of the
placeholders):

```
VIRUSTOTAL_API_KEY=abcd1234yourrealkeyhere
ABUSEIPDB_API_KEY=abcd1234yourrealkeyhere
OTX_API_KEY=abcd1234yourrealkeyhere
```

If you only have one key, just fill in that one line and leave the
others as-is (or delete those lines entirely) — the tool checks which
keys are present at runtime and only queries the sources it has a key
for.

## Why `.env` must never be shared or committed

Your API keys are tied to your personal account on each service. If
someone else gets hold of your key, they can:

- Use up your free-tier quota (locking you out until it resets)
- On some services, see your query history — meaning they'd see what
  indicators *you've* been investigating, which can leak information
  about what you're working on
- In the worst case, get your account rate-limited or suspended for
  abuse they caused, not you

**This is why `.env` is listed in `.gitignore`** — check for yourself:

```bash
cat .gitignore
```

You should see `.env` in that list. This tells Git to never track that
file, so running `git add .` or `git add -A` will **not** stage it, and
it will **never** end up in a commit or get pushed to GitHub — even
accidentally. Only `.env.example` (with fake placeholder values) is
meant to be committed and public.

**Double-check before your first commit:**

```bash
git status
```

`.env` should **not** appear in the list of files to be committed. If it
does appear, something is wrong with your `.gitignore` — stop and fix
that before committing anything.

**If you ever do accidentally commit and push a real key:** don't just
delete it and commit again — the key is still recoverable from your
Git history. Instead, immediately go to that service's dashboard and
regenerate/revoke the old key, then put the new one in your (still
gitignored) `.env`.

## Step 4: Run your first triage

```bash
python3 cli.py 8.8.8.8
```

You should see a Markdown-formatted report print to your terminal,
something like:

```
# Threat Triage Report

**Indicator:** `8.8.8.8` (ip)
**Risk Level:** ⚪ INFO (score: 0.0/100)
...
```

`8.8.8.8` is Google's public DNS server — it's expected to come back
clean. Try a domain or a hash too:

```bash
python3 cli.py example.com
python3 cli.py 44d88612fea8a8f36de82e1278abb02f   # the EICAR test file hash — a safe, standardized "fake virus" used to test antivirus detection, so this one *should* come back flagged
```

To save the report to a file instead of just printing it:

```bash
python3 cli.py 8.8.8.8 --save report.md
```

## Step 5: Try batch mode

The repo includes `sample_iocs.txt` with a few example indicators:

```bash
python3 cli.py --batch sample_iocs.txt
```

This queries all of them concurrently (5 at a time by default) and gives
you one summary report sorted by risk score, highest first. To make your
own list, create a plain text file with one indicator per line:

```
8.8.8.8
suspicious-domain.example
44d88612fea8a8f36de82e1278abb02f
```

Then run:
```bash
python3 cli.py --batch your_list.txt --save batch_report.md
```

## Troubleshooting

**`401 Unauthorized` for one of the sources**
Your key for that source is missing, wrong, or not yet active. Open
`.env` and double check the key was copied correctly (no extra spaces,
no quotes needed around the value). The other sources will still work
fine — a bad key on one source doesn't stop the others.

**`ModuleNotFoundError: No module named 'httpx'` (or similar)**
Dependencies weren't installed, or were installed into a different
Python environment than the one running the script. Re-run:
```bash
pip install -r requirements.txt --break-system-packages
```

**`No API keys found in environment`**
Either `.env` doesn't exist yet (`cp .env.example .env` first) or none
of the three key lines have a real value in them.

**Rate limit errors even with a valid key**
You've hit that service's free-tier limit (VirusTotal's is the tightest
at 4/min). Wait a minute and try again, or rely on the cache — repeat
lookups of the same indicator within the TTL window won't count against
your quota at all.

## FAQ

**Do I need all three API keys?**
No. One is enough to get a score; more sources make the combined score
more reliable since it's less dependent on any single source's blind
spots.

**Is my `.env` file safe if I only run this locally and never push it?**
Yes — as long as you don't manually `git add .env` (which `.gitignore`
prevents by default) or paste its contents somewhere public (like a
support forum or a shared chat), it stays entirely on your machine.

**Can I use this against indicators I'm not sure are safe to type into a
terminal?**
Yes — this tool only sends the indicator string itself to threat-intel
APIs for lookup; it never executes, downloads, or opens the file/URL/IP
you're checking. Typing a suspicious hash or IP is safe; that's exactly
what the tool is for.

**Where is the cache stored, and can I delete it?**
`~/.soc_triage_cache.sqlite3` by default. It's safe to delete any time
(`python3 cli.py --cache-clear`, or just remove the file) — it'll be
recreated empty on the next run.
