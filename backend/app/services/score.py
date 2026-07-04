from __future__ import annotations

from collections import Counter

from app.scanners.base import Finding


PENALTIES = {"critical": 30, "high": 15, "medium": 7, "low": 3, "info": 0}


def calculate_score(findings: list[Finding]) -> int:
    score = 100 - sum(PENALTIES[finding.severity] for finding in findings)
    return max(0, min(100, score))


def risk_level_for_score(score: int, findings: list[Finding]) -> str:
    if score >= 90:
        risk = "low"
    elif score >= 70:
        risk = "medium"
    elif score >= 40:
        risk = "high"
    else:
        risk = "critical"
    if any(finding.severity == "critical" for finding in findings):
        if score < 70:
            return "critical"
        if risk == "low":
            return "high"
    return risk


def verdict_for_score(score: int) -> str:
    if score >= 90:
        return "No obvious blocking issues found by first-pass scan."
    if score >= 70:
        return "Some issues found. Review before shipping."
    if score >= 40:
        return "High-risk issues found. Do not ship before fixing."
    return "Critical issues found. Do not ship."


def finding_counts(findings: list[Finding]) -> dict[str, int]:
    counts = Counter(finding.severity for finding in findings)
    return {severity: counts.get(severity, 0) for severity in ["critical", "high", "medium", "low", "info"]}
