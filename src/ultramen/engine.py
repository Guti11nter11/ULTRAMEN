"""Walks a directory tree and dispatches files to scanners."""

from __future__ import annotations

import os
from pathlib import Path

from .ignore import IgnoreConfig
from .models import Finding, ScanResult, Severity
from .scanners import ALL_SCANNERS
from .scanners.base import FileContext

SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox", ".nox",
    ".mypy_cache", ".pytest_cache", ".ruff_cache", "dist", "build", ".next", ".nuxt",
    "bower_components", "vendor", "site-packages", ".idea", ".vscode", "coverage",
}
MAX_BYTES = 2_000_000


def _is_binary(chunk: bytes) -> bool:
    return b"\x00" in chunk


def iter_files(root: Path, ignore: IgnoreConfig):
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        rel_dir = "" if rel_dir == "." else rel_dir
        # .github must survive the hidden-dir filter
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in SKIP_DIRS and not ignore.path_ignored(f"{rel_dir}/{d}".lstrip("/"))
        )
        for fn in sorted(filenames):
            rel = f"{rel_dir}/{fn}".lstrip("/")
            if ignore.path_ignored(rel):
                continue
            full = Path(dirpath) / fn
            if full.is_symlink() or not full.is_file():
                continue
            yield full, rel


def scan_path(
    target: str | os.PathLike,
    enabled: set[str] | None = None,
    ignore_rules: list[str] | None = None,
    min_severity: Severity = Severity.INFO,
) -> ScanResult:
    root = Path(target).resolve()
    single_file: Path | None = None
    if root.is_file():
        single_file, root = root, root.parent
    if not root.is_dir():
        raise FileNotFoundError(f"no such file or directory: {target}")

    ignore = IgnoreConfig.load(root, ignore_rules)
    result = ScanResult(root=str(root))
    scanners = {k: v for k, v in ALL_SCANNERS.items() if enabled is None or k in enabled}

    files = [(single_file, single_file.name)] if single_file else iter_files(root, ignore)
    seen: set[tuple] = set()
    for full, rel in files:
        wanted = [s for s in scanners.values() if s.matches(rel)]
        if not wanted:
            continue
        try:
            if full.stat().st_size > MAX_BYTES:
                continue
            raw = full.read_bytes()
        except OSError as exc:
            result.errors.append(f"{rel}: {exc}")
            continue
        if _is_binary(raw[:8192]):
            continue
        text = raw.decode("utf-8", errors="replace")
        ctx = FileContext(root=root, rel=rel, text=text)
        result.files_scanned += 1
        lines_cache: dict[str, list[str]] = {rel: text.splitlines()}
        for scanner in wanted:
            try:
                for f in scanner.scan(ctx):
                    if f.effective_severity < min_severity:
                        continue
                    if f.path not in lines_cache:
                        try:
                            lines_cache[f.path] = (root / f.path).read_text(encoding="utf-8", errors="replace").splitlines()
                        except OSError:
                            lines_cache[f.path] = []
                    if ignore.finding_ignored(f, lines_cache[f.path]):
                        continue
                    key = (f.rule.id, f.path, f.line, f.message)
                    if key in seen:
                        continue
                    seen.add(key)
                    result.findings.append(f)
            except ValueError as exc:  # scanner-reported parse problems
                result.errors.append(f"{rel}: {exc}")
            except Exception as exc:  # a buggy scanner must never kill the run
                result.errors.append(f"{rel}: {scanner.__name__.rsplit('.', 1)[-1]} scanner failed: {exc!r}")

    result.findings.sort(key=_sort_key)
    return result


def _sort_key(f: Finding):
    return (-int(f.effective_severity), f.path, f.line or 0, f.rule.id)
