"""Regex heuristics for malicious install-time behaviour.

These patterns are applied only to code that runs automatically when a
dependency is installed or built (npm lifecycle scripts and the files they
invoke, ``setup.py``). That narrow scope keeps false positives low: an
ordinary application is allowed to make HTTP requests, an installer is not.
"""

from __future__ import annotations

import re
from collections.abc import Iterator

from . import rules
from .models import Rule

_I = re.IGNORECASE

REMOTE_EXEC_PATTERNS = [
    re.compile(r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b", _I),
    re.compile(r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(python[0-9.]*|node|perl|ruby)\b", _I),
    re.compile(r"\b(iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n]*\|\s*iex\b", _I),
    re.compile(r"\biex\s*\(\s*\(?\s*new-object\s+net\.webclient\)?\.downloadstring", _I),
    re.compile(r"\bexec\s*\(\s*(urllib\.request\.)?urlopen\s*\(", _I),
    re.compile(r"\bexec\s*\(\s*requests\.get\s*\(", _I),
    re.compile(r"\bbash\s+-c\s+[\"']?\$\(\s*(curl|wget)\b", _I),
]

OBFUSCATION_PATTERNS = [
    re.compile(r"\beval\s*\(\s*(atob|unescape|decodeURIComponent)\s*\("),
    re.compile(r"\beval\s*\(\s*Buffer\.from\s*\("),
    re.compile(r"\beval\s*\(\s*String\.fromCharCode\s*\("),
    re.compile(r"\bnew\s+Function\s*\(\s*(atob|Buffer\.from)\s*\("),
    re.compile(r"\bexec\s*\(\s*(base64\.b64decode|codecs\.decode|bytes\.fromhex|zlib\.decompress|marshal\.loads)\s*\("),
    re.compile(r"\bexec\s*\(\s*compile\s*\(\s*base64\."),
    re.compile(r"\beval\s*\(\s*base64\.b64decode\s*\("),
    re.compile(r"\bbase64\s+(-d|--decode)\b[^\n]*\|\s*(ba)?sh\b", _I),
]

SENSITIVE_PATHS = re.compile(
    r"(\.ssh[/\\](id_[a-z0-9]+|authorized_keys|known_hosts)"
    r"|\.npmrc\b|\.pypirc\b|\.netrc\b|\.git-credentials\b"
    r"|\.aws[/\\]credentials|\.docker[/\\]config\.json|\.kube[/\\]config"
    r"|\.config[/\\]gcloud|Local Storage[/\\]leveldb|Login Data\b"
    r"|\.bash_history|\.zsh_history|wallet\.dat|Exodus[/\\]exodus\.wallet)",
    _I,
)

ENV_DUMP = re.compile(
    r"(JSON\.stringify\s*\(\s*process\.env\s*\)"
    r"|\bdict\s*\(\s*os\.environ\s*\)|\bos\.environ\.copy\s*\(\s*\)"
    r"|json\.dumps\s*\(\s*(dict\s*\(\s*)?os\.environ"
    r"|\bprintenv\b|\benv\s*\|\s*(curl|base64|nc)\b)"
)

NETWORK_CALL = re.compile(
    r"(\bfetch\s*\(|https?\.request\s*\(|https?\.get\s*\(|require\(\s*['\"](node:)?(https?|net|dgram|dns)['\"]\s*\)|\baxios\b|XMLHttpRequest"
    r"|requests\.(post|get|put)\s*\(|urlopen\s*\(|http\.client|socket\.connect"
    r"|\bcurl\b|\bwget\b|\bnc\s+-|dns\.resolve|discord(app)?\.com/api/webhooks)"
)


def line_of(text: str, index: int) -> int:
    """1-based line number for a character offset."""
    return text.count("\n", 0, index) + 1


def _line_text(text: str, line: int) -> str:
    lines = text.splitlines()
    if 1 <= line <= len(lines):
        return lines[line - 1].strip()[:200]
    return ""


def scan_install_code(text: str) -> Iterator[tuple[Rule, int, str, str]]:
    """Yield ``(rule, line, message, snippet)`` for suspicious install-time code."""
    for pat in REMOTE_EXEC_PATTERNS:
        for m in pat.finditer(text):
            ln = line_of(text, m.start())
            yield rules.REMOTE_EXEC, ln, "remote content is downloaded and executed", _line_text(text, ln)
    for pat in OBFUSCATION_PATTERNS:
        for m in pat.finditer(text):
            ln = line_of(text, m.start())
            yield rules.OBFUSCATED_EXEC, ln, "encoded payload is decoded and executed", _line_text(text, ln)
    for m in SENSITIVE_PATHS.finditer(text):
        ln = line_of(text, m.start())
        yield rules.SENSITIVE_FILE_ACCESS, ln, f"references credential store '{m.group(0)}'", _line_text(text, ln)
    env = ENV_DUMP.search(text)
    if env and NETWORK_CALL.search(text):
        ln = line_of(text, env.start())
        yield rules.ENV_EXFIL, ln, "environment variables are collected in code that also makes network calls", _line_text(text, ln)
