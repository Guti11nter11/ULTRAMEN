"""Hard-coded credential detection.

Matched values are always redacted in output: ULTRAMEN never prints a full
secret, so its reports are safe to upload as CI artifacts or SARIF.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_right
from collections.abc import Iterator

from .. import rules
from ..models import Finding, Severity
from .base import FileContext

# (label, pattern, severity override or None). Group 1 (if present) is the secret.
SIGNATURES: list[tuple[str, re.Pattern[str], Severity | None]] = [
    ("AWS access key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"), None),
    ("GitHub token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), Severity.CRITICAL),
    ("GitHub fine-grained token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"), Severity.CRITICAL),
    ("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20,})\b"), Severity.CRITICAL),
    ("npm access token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), Severity.CRITICAL),
    ("PyPI API token", re.compile(r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})"), Severity.CRITICAL),
    ("Anthropic API key", re.compile(r"\b(sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,})"), None),
    ("OpenAI API key", re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,})"), None),
    ("Stripe live secret key", re.compile(r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b"), Severity.CRITICAL),
    ("Google API key", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b"), None),
    ("Slack token", re.compile(r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b"), None),
    ("Slack webhook", re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)"), None),
    ("Discord webhook", re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d{15,22}/[A-Za-z0-9_-]{50,})"), None),
    ("Discord bot token", re.compile(r"\b([MNO][A-Za-z\d_-]{23,25}\.[A-Za-z\d_-]{6}\.[A-Za-z\d_-]{27,40})\b"), None),
    ("Telegram bot token", re.compile(r"\b(\d{8,10}:AA[A-Za-z0-9_-]{33})\b"), None),
    ("SendGrid API key", re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b"), None),
    ("Twilio API key", re.compile(r"\b(SK[0-9a-fA-F]{32})\b"), Severity.MEDIUM),
    ("Shopify access token", re.compile(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"), None),
    ("Credentials in URL", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@\"']{1,64}:([^\s:/@\"'$<>{}]{6,128})@([^\s/:?#\"']+)"), Severity.MEDIUM),
]

DOC_HOSTS = re.compile(r"(?i)^(localhost|127\.0\.0\.1|0\.0\.0\.0|host(\.com)?|.*example\.(com|org|net)|.*\.(test|local|invalid|example)|db|database|postgres|mysql|redis)$")
WEAK_DOC_PASSWORDS = {"password", "passwd", "pass", "secret", "postgres", "root", "admin", "user", "username", "mysql", "redis", "guest"}
KEY_BODY = re.compile(r"^\s*[\"']?([A-Za-z0-9+/=]{40,}|Proc-Type:|Comment:)")

# Cheap substring pre-filters: a regex only runs if one of its hints occurs.
HINTS: dict[str, tuple[str, ...]] = {
    "AWS access key ID": ("AKIA", "ASIA"),
    "GitHub token": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    "GitHub fine-grained token": ("github_pat_",),
    "GitLab token": ("glpat-",),
    "npm access token": ("npm_",),
    "PyPI API token": ("pypi-AgEI",),
    "Anthropic API key": ("sk-ant-",),
    "OpenAI API key": ("sk-proj-", "sk-svcacct-", "sk-admin-"),
    "Stripe live secret key": ("_live_",),
    "Google API key": ("AIza",),
    "Slack token": ("xox",),
    "Slack webhook": ("hooks.slack.com",),
    "Discord webhook": ("/api/webhooks/",),
    "Telegram bot token": (":AA",),
    "SendGrid API key": ("SG.",),
    "Twilio API key": ("SK",),
    "Shopify access token": ("shpat_", "shpca_", "shppa_", "shpss_"),
    "Credentials in URL": ("://",),
}
GENERIC_HINTS = ("password", "passwd", "pwd", "secret", "api_key", "api-key", "apikey", "token", "private_key", "private-key", "privatekey")

PRIVATE_KEY = re.compile(r"-----BEGIN ((?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY( BLOCK)?-----")

GENERIC = re.compile(
    r"""(?i)\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b"""
    r"""["']?[ \t]*[:=][ \t]*["']([^"'\s]{12,})["']"""
)

PLACEHOLDER = re.compile(
    r"(?i)(example|sample|dummy|changeme|change_me|placeholder|your[_-]|xxxx|\*\*\*|<|>|\$\{|\{\{|%\(|redacted|test|fake|todo|null|none|undefined|process\.env|os\.environ|getenv)"
)

MAX_LINE = 4000  # minified blobs are too noisy

SKIP_SUFFIXES = (".lock", ".min.js", ".map", ".svg", ".sum")
SKIP_NAMES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "go.sum"}


def matches(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name not in SKIP_NAMES and not name.endswith(SKIP_SUFFIXES)


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    return -sum((n / len(s)) * math.log2(n / len(s)) for n in freq.values())


def redact(secret: str) -> str:
    if len(secret) <= 8:
        return "*" * len(secret)
    return secret[:4] + "*" * min(len(secret) - 4, 12) + f"…({len(secret)} chars)"


def _redact_span(line: str, start: int, end: int) -> str:
    """Redact exactly the matched secret (not other occurrences of the same text)."""
    return (line[:start] + redact(line[start:end]) + line[end:]).strip()[:200]


def scan(ctx: FileContext) -> Iterator[Finding]:
    # Patterns run over the whole text (much faster than per line in Python);
    # offsets are mapped back to lines with a bisect over line starts.
    text = ctx.text
    lines = text.split("\n")
    starts: list[int] = []  # built lazily: most files have no hits at all

    def locate(pos: int) -> tuple[int, str, int]:
        if not starts:
            starts.append(0)
            starts.extend(m.end() for m in re.finditer("\n", text))
        idx = bisect_right(starts, pos) - 1
        line = lines[idx].rstrip("\r") if idx < len(lines) else ""
        return idx + 1, line, pos - starts[idx]

    hit_lines: set[int] = set()

    for m in PRIVATE_KEY.finditer(text):
        ln, _line, _col = locate(m.start())
        # Require real key material right after the header; a bare header is usually
        # a parser constant. Example keys in docs are still flagged: they get copied.
        nxt = next((x for x in lines[ln:ln + 3] if x.strip()), "")
        if KEY_BODY.search(nxt):
            hit_lines.add(ln)
            yield ctx.finding(rules.PRIVATE_KEY, "private key block committed", ln, "-----BEGIN … PRIVATE KEY----- (redacted)")

    lowered = text.lower()
    for label, pat, sev in SIGNATURES:
        hints = HINTS.get(label)
        if hints and not any(h in text for h in hints):
            continue
        for m in pat.finditer(text):
            secret = m.group(1)
            if PLACEHOLDER.search(secret):
                continue
            if label == "Credentials in URL" and (
                DOC_HOSTS.match(m.group(2)) or secret.lower() in WEAK_DOC_PASSWORDS or "%" in secret
            ):
                continue
            ln, line, col = locate(m.start(1))
            if len(line) > MAX_LINE or ln in hit_lines and label == "Credentials in URL":
                continue
            hit_lines.add(ln)
            snippet = _redact_span(line, col, col + len(secret))
            yield ctx.finding(rules.SECRET, f"{label} found", ln, snippet, severity=sev)

    if not any(k in lowered for k in GENERIC_HINTS):
        return
    for m in GENERIC.finditer(text):
        secret = m.group(1)
        if PLACEHOLDER.search(secret) or shannon_entropy(secret) < 3.5:
            continue
        ln, line, col = locate(m.start(1))
        if ln in hit_lines or len(line) > MAX_LINE:
            continue
        snippet = _redact_span(line, col, col + len(secret))
        yield ctx.finding(rules.SECRET, "high-entropy value assigned to a credential-like name", ln, snippet, severity=Severity.MEDIUM)
