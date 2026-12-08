"""Core data types shared by every scanner."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum


class Severity(IntEnum):
    """Ordered severity levels. Higher value means more urgent."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError as exc:
            valid = ", ".join(s.name.lower() for s in cls)
            raise ValueError(f"unknown severity {value!r} (expected one of: {valid})") from exc

    @property
    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class Rule:
    """A detection rule. Every finding points at exactly one rule."""

    id: str
    name: str
    severity: Severity
    description: str
    remediation: str
    references: tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """A single issue found in a file."""

    rule: Rule
    path: str
    message: str
    line: int | None = None
    snippet: str | None = None
    severity: Severity | None = None  # overrides rule.severity when set

    @property
    def effective_severity(self) -> Severity:
        return self.severity if self.severity is not None else self.rule.severity

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule.id,
            "rule_name": self.rule.name,
            "severity": self.effective_severity.label,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "snippet": self.snippet,
            "remediation": self.rule.remediation,
        }


@dataclass
class ScanResult:
    """Aggregated output of a scan run."""

    root: str
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    errors: list[str] = field(default_factory=list)

    def at_or_above(self, threshold: Severity) -> list[Finding]:
        return [f for f in self.findings if f.effective_severity >= threshold]

    def counts(self) -> dict[str, int]:
        out = {s.label: 0 for s in Severity}
        for f in self.findings:
            out[f.effective_severity.label] += 1
        return out
