from collectors.base import CollectorResult
from core.risk_engine import compute_risk, score_to_level


def test_score_to_level_boundaries():
    assert score_to_level(0) == "INFO"
    assert score_to_level(10) == "LOW"
    assert score_to_level(30) == "MEDIUM"
    assert score_to_level(60) == "HIGH"
    assert score_to_level(90) == "CRITICAL"


def test_compute_risk_all_clean():
    results = [
        CollectorResult(source="virustotal", indicator="8.8.8.8", found=True, confidence_score=0),
        CollectorResult(source="abuseipdb", indicator="8.8.8.8", found=False, confidence_score=0),
    ]
    verdict = compute_risk("8.8.8.8", "ip", results)
    assert verdict.risk_level == "INFO"
    assert verdict.overall_score == 0.0


def test_compute_risk_high_malicious():
    results = [
        CollectorResult(source="virustotal", indicator="1.2.3.4", found=True, confidence_score=90),
        CollectorResult(source="abuseipdb", indicator="1.2.3.4", found=True, confidence_score=95),
    ]
    verdict = compute_risk("1.2.3.4", "ip", results)
    assert verdict.risk_level == "CRITICAL"
    assert verdict.sources_hit == 2
    assert len(verdict.mitre_techniques) > 0


def test_compute_risk_ignores_errored_sources():
    results = [
        CollectorResult(source="virustotal", indicator="x", found=False, error="timeout"),
        CollectorResult(source="abuseipdb", indicator="x", found=True, confidence_score=50),
    ]
    verdict = compute_risk("x", "ip", results)
    assert verdict.sources_checked == 2
    assert verdict.overall_score == 50.0
