from __future__ import annotations

import textwrap
from pathlib import Path

import pytest

from ultramen.engine import scan_path


@pytest.fixture
def project(tmp_path: Path):
    """Write files into a temp project: project({"a/b.txt": "..."}) -> Path."""

    def make(files: dict[str, str]) -> Path:
        for rel, content in files.items():
            p = tmp_path / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(textwrap.dedent(content).lstrip("\n"), encoding="utf-8")
        return tmp_path

    return make


def rule_ids(path, **kw) -> list[str]:
    return [f.rule.id for f in scan_path(path, **kw).findings]
