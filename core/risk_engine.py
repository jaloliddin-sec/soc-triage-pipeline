"""
Risk scoring engine.

Combines results from multiple threat-intel collectors into a single,
weighted verdict. Weighting exists because sources differ in reliability
and coverage — e.g. VirusTotal's multi-engine consensus is generally more
reliable for file hashes than a single reputation feed, so it carries more
weight in the final score.
"""

from dataclasses import dataclass, field
from typing import Optional

SOURCE_WEIGHTS = {
    "virustotal": 0.5,
    "abuseipdb": 0.3,
    "otx": 0.2,
}

RISK_LEVELS = [
    (75, "CRITICAL"),
    (50, "HIGH"),
    (25, "MEDIUM"),
    (1, "LOW"),
    (0, "INFO"),
]


@dataclass
class TriageVerdict:
    indicator: str
    indicator_type: str
    overall_score: float
    risk_level: str
    sources_checked: int
    sources_hit: int
    per_source: list = field(default_factory=list)
    mitre_techniques: list = field(default_factory=list)
    notes: Optional[str] = None


def score_to_level(score: float) -> str:
    for threshold, level in RISK_LEVELS:
        if score >= threshold:
            return level
    return "INFO"


def compute_risk(indicator: str, indicator_type: str, results: list) -> TriageVerdict:
    weighted_sum = 0.0
    weight_total = 0.0
    sources_hit = 0

    for r in results:
        if r.error is not None:
            continue
        weight = SOURCE_WEIGHTS.get(r.source, 0.1)
        weighted_sum += r.confidence_score * weight
        weight_total += weight
        if r.found:
            sources_hit += 1

    overall_score = round(weighted_sum / weight_total, 2) if weight_total > 0 else 0.0
    level = score_to_level(overall_score)

    return TriageVerdict(
        indicator=indicator,
        indicator_type=indicator_type,
        overall_score=overall_score,
        risk_level=level,
        sources_checked=len(results),
        sources_hit=sources_hit,
        per_source=results,
        mitre_techniques=map_to_mitre(indicator_type, level),
    )


MITRE_HINTS = {
    "ip": {
        "HIGH": [("T1071", "Application Layer Protocol - possible C2 channel")],
        "CRITICAL": [
            ("T1071", "Application Layer Protocol - possible C2 channel"),
            ("T1071.001", "Web Protocols - check for beaconing pattern"),
        ],
    },
    "domain": {
        "HIGH": [("T1568", "Dynamic Resolution - possible domain generation algorithm use")],
        "CRITICAL": [
            ("T1566.002", "Spearphishing Link - check email gateway logs"),
            ("T1071.001", "Web Protocols - possible C2 domain"),
        ],
    },
    "hash": {
        "HIGH": [("T1204", "User Execution - check endpoint for execution artifacts")],
        "CRITICAL": [
            ("T1204", "User Execution - check endpoint for execution artifacts"),
            ("T1055", "Process Injection - check for anomalous child processes"),
        ],
    },
    "url": {
        "HIGH": [("T1566.002", "Spearphishing Link - check who received/clicked")],
        "CRITICAL": [
            ("T1566.002", "Spearphishing Link - check who received/clicked"),
            ("T1204.001", "Malicious Link - check browser/download history"),
        ],
    },
}


def map_to_mitre(indicator_type: str, level: str) -> list:
    hints = MITRE_HINTS.get(indicator_type, {})
    return hints.get(level, [])
