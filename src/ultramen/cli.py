"""Command-line interface.

Exit codes:
  0  no findings at or above --fail-on
  1  findings at or above --fail-on
  2  usage or runtime error
"""

from __future__ import annotations

import argparse
import os
import sys

from . import __version__
from .engine import scan_path
from .models import Severity
from .report import RENDERERS, render_rules_markdown, render_text
from .rules import ALL_RULES
from .scanners import ALL_SCANNERS
from .typosquat import find_typosquat_target


def _fail_on(value: str) -> Severity | None:
    return None if value.lower() == "none" else _severity(value)


def _severity(value: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="ultramen",
        description="Offline supply-chain security scanner for npm, PyPI and GitHub Actions.",
    )
    p.add_argument("--version", action="version", version=f"ultramen {__version__}")
    sub = p.add_subparsers(dest="command")

    s = sub.add_parser("scan", help="scan a directory or file")
    s.add_argument("path", nargs="?", default=".")
    s.add_argument("-f", "--format", choices=sorted(RENDERERS), default="text")
    s.add_argument("-o", "--output", help="write the report to a file instead of stdout")
    s.add_argument("--fail-on", type=_fail_on, default=Severity.HIGH, metavar="SEVERITY",
                   help="exit 1 if any finding is at or above this severity (default: high; 'none' never fails)")
    s.add_argument("--min-severity", type=_severity, default=Severity.LOW, metavar="SEVERITY",
                   help="hide findings below this severity (default: low)")
    s.add_argument("--only", action="append", choices=sorted(ALL_SCANNERS), metavar="SCANNER",
                   help=f"run only these scanners (repeatable): {', '.join(sorted(ALL_SCANNERS))}")
    s.add_argument("--ignore-rule", action="append", default=[], metavar="ID", help="suppress a rule ID, e.g. UM105")
    s.add_argument("--summary-file", help="also append a Markdown summary here (e.g. $GITHUB_STEP_SUMMARY)")
    s.add_argument("--no-color", action="store_true", help="disable ANSI colours")

    r = sub.add_parser("rules", help="list every detection rule")
    r.add_argument("--markdown", action="store_true", help="print the rule catalogue as Markdown")

    c = sub.add_parser("check-name", help="check whether a package name looks like a typosquat")
    c.add_argument("name")
    c.add_argument("-e", "--ecosystem", choices=["npm", "pypi"], required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    # Windows consoles default to a legacy code page that cannot encode ✔ or emoji.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure") and (stream.encoding or "").lower() not in ("utf-8", "utf8"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "rules":
        if args.markdown:
            sys.stdout.write(render_rules_markdown())
            return 0
        for r in ALL_RULES:
            print(f"{r.id}  {r.severity.label:8}  {r.name}\n        {r.description}")
        return 0

    if args.command == "check-name":
        hit = find_typosquat_target(args.name, args.ecosystem)
        if hit:
            print(f"⚠ '{args.name}' looks like a typosquat of '{hit[0]}': {hit[1]}")
            return 1
        print(f"✔ '{args.name}' does not resemble a popular {args.ecosystem} package")
        return 0

    if args.command != "scan":
        parser.print_help()
        return 2

    try:
        result = scan_path(
            args.path,
            enabled=set(args.only) if args.only else None,
            ignore_rules=args.ignore_rule,
            min_severity=args.min_severity,
        )
    except FileNotFoundError as exc:
        print(f"ultramen: error: {exc}", file=sys.stderr)
        return 2

    if args.format == "text":
        color = not args.no_color and not args.output and sys.stdout.isatty() and "NO_COLOR" not in os.environ
        report = render_text(result, color=color)
    else:
        report = RENDERERS[args.format](result)

    if args.output:
        with open(args.output, "w", encoding="utf-8") as fh:
            fh.write(report)
    else:
        sys.stdout.write(report)

    if args.summary_file:
        with open(args.summary_file, "a", encoding="utf-8") as fh:
            fh.write(RENDERERS["markdown"](result))

    if args.fail_on is None:
        return 0
    return 1 if result.at_or_above(args.fail_on) else 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
