import json
import shutil
from pathlib import Path

import pytest

from ultramen.cli import main
from ultramen.engine import scan_path
from ultramen.rules import ALL_RULES, RULES_BY_ID

DEMO = Path(__file__).resolve().parent.parent / "examples" / "vulnerable-project"


def test_rule_ids_unique_and_well_formed():
    assert len(RULES_BY_ID) == len(ALL_RULES)
    for r in ALL_RULES:
        assert r.id.startswith("UM") and len(r.id) == 5
        assert r.description and r.remediation


def test_demo_project_covers_many_rules():
    res = scan_path(DEMO)
    found = {f.rule.id for f in res.findings}
    assert {"UM101", "UM102", "UM202", "UM203", "UM204", "UM205", "UM402", "UM403"} <= found
    assert res.errors == []


def test_exit_codes(project, capsys):
    clean = project({"requirements.txt": "requests==2.32.3\n"})
    assert main(["scan", str(clean)]) == 0
    assert main(["scan", str(DEMO)]) == 1
    assert main(["scan", str(DEMO), "--fail-on", "none"]) == 0
    assert main(["scan", "/definitely/not/here"]) == 2


def test_fail_on_threshold(project):
    root = project({"requirements.txt": "flask\n"})  # only a LOW finding
    assert main(["scan", str(root)]) == 0
    assert main(["scan", str(root), "--fail-on", "low"]) == 1
    assert main(["scan", str(root), "--min-severity", "medium", "--fail-on", "low"]) == 0


def test_json_output(capsys):
    main(["scan", str(DEMO), "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert data["tool"] == "ultramen"
    assert data["summary"]["critical"] >= 3
    assert all({"rule_id", "severity", "path", "message"} <= f.keys() for f in data["findings"])


def test_sarif_output(tmp_path):
    out = tmp_path / "r.sarif"
    main(["scan", str(DEMO), "-f", "sarif", "-o", str(out)])
    doc = json.loads(out.read_text(encoding="utf-8"))
    run = doc["runs"][0]
    assert doc["version"] == "2.1.0"
    rule_ids = [r["id"] for r in run["tool"]["driver"]["rules"]]
    for res in run["results"]:
        assert rule_ids[res["ruleIndex"]] == res["ruleId"]
        loc = res["locations"][0]["physicalLocation"]
        assert not loc["artifactLocation"]["uri"].startswith("/")
        assert loc["region"]["startLine"] >= 1
        assert res["level"] in {"error", "warning", "note"}


def test_markdown_summary_file(tmp_path, capsys):
    summary = tmp_path / "summary.md"
    main(["scan", str(DEMO), "--summary-file", str(summary), "--no-color"])
    text = summary.read_text(encoding="utf-8")
    assert text.startswith("## 🛡️ ULTRAMEN")
    assert "| Severity | Rule |" in text


def test_text_output_without_color(capsys):
    main(["scan", str(DEMO), "--no-color"])
    out = capsys.readouterr().out
    assert "\033[" not in out
    assert "finding(s)" in out


def test_only_flag(capsys):
    main(["scan", str(DEMO), "--only", "actions", "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert {f["rule_id"][:3] for f in data["findings"]} == {"UM4"}


def test_ignore_file_and_inline(tmp_path):
    shutil.copytree(DEMO, tmp_path / "p")
    root = tmp_path / "p"
    before = scan_path(root)
    (root / ".ultramenignore").write_text("scripts/**\nrule:UM101 package.json\nrule:UM105\n")
    req = root / "requirements.txt"
    req.write_text(req.read_text(encoding="utf-8").replace("reqeusts==2.31.0", "reqeusts==2.31.0  # ultramen:ignore UM101"))
    after = scan_path(root)
    assert not any(f.path.startswith("scripts/") for f in after.findings)
    assert not any(f.rule.id == "UM101" and f.path in ("package.json", "requirements.txt") for f in after.findings)
    assert not any(f.rule.id == "UM105" for f in after.findings)
    assert any(f.rule.id == "UM101" and f.path == "setup.py" for f in after.findings)
    assert len(after.findings) < len(before.findings)


def test_ignore_rule_flag(capsys):
    main(["scan", str(DEMO), "--ignore-rule", "um101", "-f", "json"])
    data = json.loads(capsys.readouterr().out)
    assert all(f["rule_id"] != "UM101" for f in data["findings"])


def test_scan_single_file(capsys):
    assert main(["scan", str(DEMO / "requirements.txt"), "-f", "json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {f["path"] for f in data["findings"]} == {"requirements.txt"}


def test_skips_node_modules(project):
    root = project({"node_modules/x/package.json": '{"dependencies": {"axois": "1"}}'})
    assert scan_path(root).files_scanned == 0


@pytest.mark.parametrize("name,code", [("axois", 1), ("axios", 0)])
def test_check_name(name, code, capsys):
    assert main(["check-name", name, "-e", "npm"]) == code


def test_rules_command(capsys):
    assert main(["rules"]) == 0
    assert "UM403" in capsys.readouterr().out


def test_rules_doc_in_sync():
    from ultramen.report import render_rules_markdown

    doc = Path(__file__).resolve().parent.parent / "docs" / "RULES.md"
    assert doc.read_text(encoding="utf-8") == render_rules_markdown(), "run: ultramen rules --markdown > docs/RULES.md"


def test_terminal_escapes_from_scanned_files_are_neutralised(project, capsys):
    root = project({"requirements.txt": "flask  # \x1b]0;pwned\x07\x1b[2J‮\n"})
    main(["scan", str(root), "--no-color", "--fail-on", "none"])
    out = capsys.readouterr().out
    assert "\x1b" not in out and "\x07" not in out and "‮" not in out
    assert "\\x1b" in out
