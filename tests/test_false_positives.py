"""Precision and recall on real-world code: the CPython standard library.

* Precision: library code full of URLs, crypto, subprocess calls and example
  credentials in docstrings must produce zero findings.
* Recall: CPython's own test suite ships real private keys for its TLS tests
  (``test/certdata``). Where that directory is installed, every one of them
  must be reported, and nothing but private keys may be reported there.
"""

import os
import re
import sysconfig
from pathlib import Path

import pytest

from ultramen.engine import scan_path

STDLIB = Path(sysconfig.get_paths()["stdlib"])
TEST_DIRS = ("test/", "idlelib/idle_test/", "tkinter/test/", "unittest/test/", "lib2to3/tests/")


@pytest.fixture(scope="module")
def stdlib_result():
    assert (STDLIB / "os.py").is_file()
    return scan_path(STDLIB)


def test_stdlib_library_code_has_no_findings(stdlib_result):
    assert stdlib_result.files_scanned > 500
    offenders = [
        f"{f.rule.id} {f.path}:{f.line} {f.message}"
        for f in stdlib_result.findings
        if not f.path.startswith(TEST_DIRS)
    ]
    assert offenders == [], "\n".join(offenders[:20])


def test_stdlib_test_keys_are_all_detected(stdlib_result):
    certdata = STDLIB / "test" / "certdata"
    if not certdata.is_dir():
        pytest.skip("CPython test suite not installed on this interpreter")
    # A key "counts" when its header is followed by base64 key material. CPython's
    # badkey.pem deliberately holds placeholder text instead and must not be flagged.
    real_key = re.compile(r"PRIVATE KEY-----\r?\n(?:Proc-Type:.*\n.*\n\r?\n)?[A-Za-z0-9+/]{40,}")
    expected = {
        f"test/certdata/{p.name}"
        for p in certdata.glob("*.pem")
        if real_key.search(p.read_text(encoding="utf-8", errors="replace"))
    }
    found = {f.path for f in stdlib_result.findings if f.rule.id == "UM302"}
    assert expected and expected <= found
    in_certdata = {f.rule.id for f in stdlib_result.findings if f.path.startswith("test/certdata/")}
    assert in_certdata <= {"UM302"}


def test_this_repository_is_clean():
    root = Path(__file__).resolve().parent.parent
    result = scan_path(root)  # honours .ultramenignore (examples/ and tests/)
    assert [f"{f.rule.id} {f.path}:{f.line}" for f in result.findings] == []
    assert os.path.exists(root / ".ultramenignore")
