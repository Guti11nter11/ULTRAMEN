"""Shared helpers for scanners."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath

from ..models import Finding, Rule, Severity


@dataclass
class FileContext:
    root: Path
    rel: str  # POSIX-style path relative to root
    text: str

    @property
    def name(self) -> str:
        return PurePosixPath(self.rel).name

    def find_line(self, needle: str, start_line: int = 1) -> int | None:
        """First line (>= start_line) that contains ``needle``."""
        for i, line in enumerate(self.text.splitlines()[start_line - 1:], start=start_line):
            if needle in line:
                return i
        return None

    def find_line_regex(self, pattern: str) -> int | None:
        m = re.search(pattern, self.text, re.MULTILINE)
        return self.text.count("\n", 0, m.start()) + 1 if m else None

    def line_text(self, line: int | None) -> str | None:
        if not line:
            return None
        lines = self.text.splitlines()
        return lines[line - 1].strip()[:200] if line <= len(lines) else None

    def read_relative(self, other: str) -> tuple[str, str] | None:
        """Read a file relative to this file's directory, staying inside root."""
        base = (self.root / self.rel).parent
        target = (base / other).resolve()
        try:
            rel = target.relative_to(self.root.resolve()).as_posix()
        except ValueError:
            return None
        if not target.is_file() or target.stat().st_size > 1_000_000:
            return None
        return rel, target.read_text(encoding="utf-8", errors="replace")

    def finding(
        self,
        rule: Rule,
        message: str,
        line: int | None = None,
        snippet: str | None = None,
        severity: Severity | None = None,
        path: str | None = None,
    ) -> Finding:
        if snippet is None:
            snippet = self.line_text(line)
        return Finding(rule, path or self.rel, message, line, snippet, severity)
