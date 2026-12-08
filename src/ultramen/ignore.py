"""Suppression support: ``.ultramenignore`` files and inline comments.

``.ultramenignore`` syntax (one entry per line, ``#`` starts a comment)::

    tests/fixtures/**          # ignore every finding under a path glob
    rule:UM105                 # ignore a rule everywhere
    rule:UM401 .github/**      # ignore a rule only under a path glob

Inline: put ``ultramen:ignore`` (optionally ``ultramen:ignore UM301``) in a
comment on the offending line.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path

from .models import Finding

INLINE = re.compile(r"ultramen:\s*ignore(?:\s+((?:UM\d{3}[ ,]*)+))?", re.IGNORECASE)


def _glob_match(path: str, pattern: str) -> bool:
    pattern = pattern.rstrip("/")
    if fnmatch.fnmatch(path, pattern):
        return True
    # "dir" or "dir/**" should match everything below dir
    base = pattern[:-3] if pattern.endswith("/**") else pattern
    return path == base or path.startswith(base + "/")


@dataclass
class IgnoreConfig:
    paths: list[str] = field(default_factory=list)
    rules: list[tuple[str, str | None]] = field(default_factory=list)

    @classmethod
    def load(cls, root: Path, extra_rules: list[str] | None = None) -> IgnoreConfig:
        cfg = cls()
        f = root / ".ultramenignore"
        if f.is_file():
            for raw in f.read_text(encoding="utf-8", errors="replace").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                if line.lower().startswith("rule:"):
                    parts = line[5:].split(None, 1)
                    cfg.rules.append((parts[0].upper(), parts[1] if len(parts) > 1 else None))
                else:
                    cfg.paths.append(line)
        for rid in extra_rules or []:
            cfg.rules.append((rid.upper(), None))
        return cfg

    def path_ignored(self, rel: str) -> bool:
        return any(_glob_match(rel, p) for p in self.paths)

    def finding_ignored(self, finding: Finding, file_lines: list[str] | None) -> bool:
        if self.path_ignored(finding.path):
            return True
        for rid, glob in self.rules:
            if rid == finding.rule.id and (glob is None or _glob_match(finding.path, glob)):
                return True
        if file_lines and finding.line and 1 <= finding.line <= len(file_lines):
            m = INLINE.search(file_lines[finding.line - 1])
            if m:
                ids = m.group(1)
                if not ids or finding.rule.id in re.findall(r"UM\d{3}", ids.upper()):
                    return True
        return False
