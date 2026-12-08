"""Output formats: text, json, sarif, markdown."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import ScanResult, Severity
from .rules import ALL_RULES

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_RESET = "\033[0m"
_DIM = "\033[2m"
_BOLD = "\033[1m"


def _text_finding(f, c) -> list[str]:
    sev = f.effective_severity
    loc = f":{f.line}" if f.line else ""
    lines = [
        f"  {c(_COLORS[sev], f' {sev.label.upper():8} ')} {f.rule.id} {f.rule.name}{c(_DIM, loc)}",
        f"      {f.message}",
    ]
    if f.snippet:
        lines.append(c(_DIM, f"      │ {f.snippet}"))
    lines.append(c(_DIM, f"      ↳ {f.rule.remediation}"))
    return lines


def render_text(result: ScanResult, color: bool = True) -> str:
    def c(code: str, s: str) -> str:
        return f"{code}{s}{_RESET}" if color else s

    out: list[str] = []
    if not result.findings:
        out.append(c("\033[32m", f"✔ No supply-chain issues found ({result.files_scanned} files scanned)."))
    by_path: dict[str, list] = {}
    for f in result.findings:
        by_path.setdefault(f.path, []).append(f)
    ordered = sorted(by_path.items(), key=lambda kv: (-max(int(x.effective_severity) for x in kv[1]), kv[0]))
    for path, group in ordered:
        out.append("")
        out.append(c(_BOLD, path))
        for f in group:
            out.extend(_text_finding(f, c))
    for e in result.errors:
        out.append(c("\033[33m", f"warning: {e}"))
    if result.findings:
        counts = result.counts()
        summary = ", ".join(f"{n} {k}" for k, n in sorted(counts.items(), key=lambda kv: -Severity.parse(kv[0])) if n)
        out.append("")
        out.append(c(_BOLD, f"{len(result.findings)} finding(s) in {result.files_scanned} files: {summary}"))
    return "\n".join(out).lstrip("\n") + "\n"


def render_json(result: ScanResult) -> str:
    return json.dumps(
        {
            "tool": "ultramen",
            "version": __version__,
            "root": result.root,
            "files_scanned": result.files_scanned,
            "summary": result.counts(),
            "findings": [f.to_dict() for f in result.findings],
            "errors": result.errors,
        },
        indent=2,
    ) + "\n"


_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "0.0",
}


def render_sarif(result: ScanResult) -> str:
    """SARIF 2.1.0, accepted by GitHub code scanning (upload-sarif)."""
    rules = [
        {
            "id": r.id,
            "name": r.name,
            "shortDescription": {"text": r.description},
            "fullDescription": {"text": r.description},
            "help": {"text": r.remediation, "markdown": f"**Remediation:** {r.remediation}"},
            "helpUri": r.references[0] if r.references else "https://github.com/Guti11nter11/ULTRAMEN#rules",
            "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
            "properties": {
                "tags": ["security", "supply-chain"],
                "security-severity": _SECURITY_SEVERITY[r.severity],
            },
        }
        for r in ALL_RULES
    ]
    index = {r["id"]: i for i, r in enumerate(rules)}
    results = []
    for f in result.findings:
        region = {"startLine": f.line} if f.line else {"startLine": 1}
        results.append(
            {
                "ruleId": f.rule.id,
                "ruleIndex": index[f.rule.id],
                "level": _SARIF_LEVEL[f.effective_severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.path, "uriBaseId": "%SRCROOT%"},
                            "region": region,
                        }
                    }
                ],
                "properties": {"security-severity": _SECURITY_SEVERITY[f.effective_severity]},
            }
        )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ULTRAMEN",
                        "version": __version__,
                        "informationUri": "https://github.com/Guti11nter11/ULTRAMEN",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2) + "\n"


_EMOJI = {
    Severity.CRITICAL: "🟥",
    Severity.HIGH: "🟧",
    Severity.MEDIUM: "🟨",
    Severity.LOW: "🟦",
    Severity.INFO: "⬜",
}


def render_markdown(result: ScanResult) -> str:
    """Compact report for PR comments and $GITHUB_STEP_SUMMARY."""
    lines = ["## 🛡️ ULTRAMEN supply-chain scan", ""]
    if not result.findings:
        lines.append(f"✅ No issues found in {result.files_scanned} files.")
        return "\n".join(lines) + "\n"
    counts = Counter(f.effective_severity for f in result.findings)
    lines.append(" · ".join(f"{_EMOJI[s]} **{counts[s]}** {s.label}" for s in sorted(counts, reverse=True)))
    lines += ["", "| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
    for f in result.findings:
        loc = f"`{f.path}:{f.line}`" if f.line else f"`{f.path}`"
        msg = f.message.replace("|", "\\|")
        lines.append(f"| {_EMOJI[f.effective_severity]} {f.effective_severity.label} | {f.rule.id} {f.rule.name} | {loc} | {msg} |")
    return "\n".join(lines) + "\n"


RENDERERS = {
    "text": render_text,
    "json": render_json,
    "sarif": render_sarif,
    "markdown": render_markdown,
}
