"""
Indicator type detection and basic input validation/sanitization.

Keeping this centralized matters for security: every indicator that flows
into the pipeline (and eventually into external API calls) passes through
here first, so we validate shape before it's used anywhere downstream.
"""

import re

IPV4_RE = re.compile(
    r"^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$"
)
DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$"
)
MD5_RE = re.compile(r"^[a-fA-F0-9]{32}$")
SHA1_RE = re.compile(r"^[a-fA-F0-9]{40}$")
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")


class InvalidIndicatorError(ValueError):
    pass


def detect_indicator_type(raw: str) -> str:
    """
    Returns one of: "ip", "domain", "hash", "url"
    Raises InvalidIndicatorError if nothing matches — this refusal-by-default
    behavior prevents malformed input from silently reaching an API call.
    """
    value = raw.strip()

    if not value or len(value) > 2048:
        raise InvalidIndicatorError("Empty or excessively long input")

    if value.startswith("http://") or value.startswith("https://"):
        return "url"
    if IPV4_RE.match(value):
        return "ip"
    if MD5_RE.match(value) or SHA1_RE.match(value) or SHA256_RE.match(value):
        return "hash"
    if DOMAIN_RE.match(value):
        return "domain"

    raise InvalidIndicatorError(f"Could not classify indicator: {raw!r}")
