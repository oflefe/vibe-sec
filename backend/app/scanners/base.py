from __future__ import annotations

from dataclasses import dataclass


Severity = str
Confidence = str


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    category: str
    title: str
    file_path: str | None
    line_number: int | None
    evidence: str
    why_it_matters: str
    exact_fix: str
    confidence: Confidence


@dataclass(frozen=True)
class Rule:
    id: str
    category: str
    severity: Severity
    title: str
    description: str
    pattern: str | None
    file_globs: list[str]
    exclude_globs: list[str]
    confidence: Confidence
    why_it_matters: str
    exact_fix: str
