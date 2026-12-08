"""False-positive regression: the CPython standard library is large, real-world
code full of URLs, crypto, subprocess calls and example credentials in docs.
ULTRAMEN must report nothing on it."""

import os
import sysconfig
from pathlib import Path

from ultramen.engine import scan_path


def test_stdlib_has_no_findings():
    stdlib = Path(sysconfig.get_paths()["stdlib"])
    assert (stdlib / "os.py").is_file()
    result = scan_path(stdlib)
    assert result.files_scanned > 500
    offenders = [f"{f.rule.id} {f.path}:{f.line} {f.message}" for f in result.findings]
    assert offenders == [], "\n".join(offenders[:20])


def test_this_repository_is_clean():
    root = Path(__file__).resolve().parent.parent
    result = scan_path(root)  # honours .ultramenignore (examples/ and tests/)
    assert [f"{f.rule.id} {f.path}:{f.line}" for f in result.findings] == []
    assert os.path.exists(root / ".ultramenignore")
