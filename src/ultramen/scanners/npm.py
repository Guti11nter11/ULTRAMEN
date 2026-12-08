"""npm ecosystem: package.json, package-lock.json / npm-shrinkwrap.json, yarn.lock."""

from __future__ import annotations

import json
import re
import shlex
from collections import defaultdict
from collections.abc import Iterator
from pathlib import Path
from urllib.parse import urlparse

from .. import rules
from ..models import Finding, Severity
from ..patterns import scan_install_code
from ..typosquat import find_typosquat_target
from .base import FileContext

DEP_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
INSTALL_HOOKS = ("preinstall", "install", "postinstall", "preuninstall", "postuninstall")
TRUSTED_REGISTRIES = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com"}
SCRIPT_EXTS = (".js", ".cjs", ".mjs", ".sh", ".py", ".ts")


def matches(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    return name in ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock")


def scan(ctx: FileContext) -> Iterator[Finding]:
    if ctx.name == "package.json":
        yield from _scan_manifest(ctx)
    elif ctx.name == "yarn.lock":
        yield from _scan_yarn_lock(ctx)
    else:
        yield from _scan_npm_lock(ctx)


# --- package.json ----------------------------------------------------------

def _classify_spec(spec: str) -> str:
    s = spec.strip()
    if s in ("", "*", "latest", "x"):
        return "wildcard"
    if s.startswith("http://") or s.startswith("git+http://"):
        return "insecure"
    if re.match(r"^(git\+|git:|github:|gitlab:|bitbucket:|https?://)", s):
        return "url"
    if re.match(r"^[\w.-]+/[\w.-]+(#.*)?$", s):  # user/repo shorthand
        return "url"
    return "ok"


def _scan_manifest(ctx: FileContext) -> Iterator[Finding]:
    try:
        data = json.loads(ctx.text)
    except json.JSONDecodeError:
        return  # not our job to lint broken JSON
    if not isinstance(data, dict):
        return

    local = _workspace_packages(ctx)
    for section in DEP_SECTIONS:
        deps = data.get(section)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if not isinstance(spec, str) or name in local:
                continue  # monorepo packages resolve locally, never from the registry
            line = ctx.find_line(f'"{name}"')
            hit = find_typosquat_target(name, "npm")
            if hit:
                target, why = hit
                yield ctx.finding(rules.TYPOSQUAT, f"'{name}' may be impersonating '{target}': {why}", line)
            kind = _classify_spec(spec)
            if kind == "wildcard":
                yield ctx.finding(rules.WILDCARD_VERSION, f"'{name}' accepts any version ({spec or 'empty'!s})", line)
            elif kind == "insecure":
                yield ctx.finding(rules.INSECURE_SOURCE, f"'{name}' is fetched over plain HTTP", line)
            elif kind == "url":
                pinned = bool(re.search(r"#[0-9a-f]{40}$", spec))
                sev = Severity.LOW if pinned else None
                msg = f"'{name}' is installed from {spec}" + ("" if pinned else " (not pinned to a commit SHA)")
                yield ctx.finding(rules.DIRECT_URL_DEP, msg, line, severity=sev)

    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in INSTALL_HOOKS:
            cmd = scripts.get(hook)
            if not isinstance(cmd, str):
                continue
            line = ctx.find_line(f'"{hook}"')
            yield ctx.finding(rules.INSTALL_SCRIPT, f"'{hook}' runs automatically on install: {cmd[:120]}", line)
            for rule, _ln, msg, _snip in scan_install_code(cmd):
                yield ctx.finding(rule, f"{hook} script: {msg}", line)
            yield from _scan_invoked_files(ctx, hook, cmd)


def _workspace_names(manifest: Path) -> frozenset[str]:
    """Names of the packages an npm/yarn workspace root declares."""
    try:
        data = json.loads(manifest.read_text(encoding="utf-8", errors="replace"))
    except (OSError, json.JSONDecodeError):
        return frozenset()
    ws = data.get("workspaces") if isinstance(data, dict) else None
    if isinstance(ws, dict):
        ws = ws.get("packages")
    if not isinstance(ws, list):
        return frozenset()
    names: set[str] = set()
    base = manifest.parent
    for pattern in ws:
        if not isinstance(pattern, str) or ".." in pattern or pattern.startswith("/"):
            continue
        for pkg in base.glob(pattern.rstrip("/") + "/package.json"):
            try:
                name = json.loads(pkg.read_text(encoding="utf-8", errors="replace")).get("name")
            except (OSError, json.JSONDecodeError, AttributeError):
                continue
            if isinstance(name, str):
                names.add(name)
    return frozenset(names)


def _workspace_packages(ctx: FileContext) -> frozenset[str]:
    """Local packages visible to this manifest: its own workspaces and any ancestor's."""
    root = ctx.root.resolve()
    current = (root / ctx.rel).resolve().parent
    names: set[str] = set()
    while True:
        manifest = current / "package.json"
        if manifest.is_file():
            names |= _workspace_names(manifest)
        if current == root or root not in current.parents:
            break
        current = current.parent
    return frozenset(names)


def _scan_invoked_files(ctx: FileContext, hook: str, cmd: str) -> Iterator[Finding]:
    """Follow `node install.js` style commands and audit the invoked file."""
    try:
        tokens = shlex.split(cmd)
    except ValueError:
        tokens = cmd.split()
    seen: set[str] = set()
    for tok in tokens:
        if tok.endswith(SCRIPT_EXTS) and not tok.startswith("-") and tok not in seen:
            seen.add(tok)
            loaded = ctx.read_relative(tok)
            if loaded is None:
                continue
            rel, text = loaded
            for rule, ln, msg, snip in scan_install_code(text):
                yield ctx.finding(rule, f"{msg} (invoked by '{hook}' in {ctx.rel})", ln, snip, path=rel)


# --- lockfiles -------------------------------------------------------------

def _host_findings(
    ctx: FileContext,
    by_host: dict[str, list[str]],
    insecure: list[str],
    missing_integrity: list[str],
) -> Iterator[Finding]:
    for host, pkgs in sorted(by_host.items()):
        examples = ", ".join(pkgs[:5]) + (f" and {len(pkgs) - 5} more" if len(pkgs) > 5 else "")
        yield ctx.finding(
            rules.UNEXPECTED_REGISTRY,
            f"{len(pkgs)} package(s) resolved from '{host}': {examples}",
            ctx.find_line(host),
        )
    if insecure:
        examples = ", ".join(insecure[:5])
        yield ctx.finding(
            rules.INSECURE_SOURCE,
            f"{len(insecure)} package(s) resolved over plain HTTP: {examples}",
            ctx.find_line("http://"),
        )
    if missing_integrity:
        examples = ", ".join(missing_integrity[:5]) + (
            f" and {len(missing_integrity) - 5} more" if len(missing_integrity) > 5 else ""
        )
        yield ctx.finding(
            rules.MISSING_INTEGRITY,
            f"{len(missing_integrity)} lockfile entr(y/ies) without integrity hash: {examples}",
        )


def _check_resolved(
    name: str,
    resolved: str,
    integrity: object,
    by_host: dict[str, list[str]],
    insecure: list[str],
    missing: list[str],
) -> None:
    if resolved.startswith(("git+", "git:", "github:", "file:")):
        return
    parsed = urlparse(resolved)
    if parsed.scheme == "http":
        insecure.append(name)
    if parsed.hostname and parsed.hostname not in TRUSTED_REGISTRIES:
        by_host[parsed.hostname].append(name)
    if parsed.scheme in ("http", "https") and not integrity:
        missing.append(name)


def _scan_npm_lock(ctx: FileContext) -> Iterator[Finding]:
    try:
        data = json.loads(ctx.text)
    except json.JSONDecodeError:
        return
    by_host: dict[str, list[str]] = defaultdict(list)
    insecure: list[str] = []
    missing: list[str] = []

    packages = data.get("packages")
    if isinstance(packages, dict):  # lockfileVersion 2/3
        for key, meta in packages.items():
            if not key or not isinstance(meta, dict) or meta.get("link"):
                continue
            name = key.rsplit("node_modules/", 1)[-1]
            resolved = meta.get("resolved")
            if isinstance(resolved, str):
                _check_resolved(name, resolved, meta.get("integrity"), by_host, insecure, missing)
    else:  # lockfileVersion 1: nested "dependencies"
        def walk(deps: dict) -> None:
            for name, meta in deps.items():
                if not isinstance(meta, dict):
                    continue
                resolved = meta.get("resolved")
                if isinstance(resolved, str):
                    _check_resolved(name, resolved, meta.get("integrity"), by_host, insecure, missing)
                if isinstance(meta.get("dependencies"), dict):
                    walk(meta["dependencies"])

        if isinstance(data.get("dependencies"), dict):
            walk(data["dependencies"])

    yield from _host_findings(ctx, by_host, insecure, missing)


_YARN_RESOLVED = re.compile(r'^\s+resolved\s+"?([^"\s]+)"?', re.MULTILINE)


def _scan_yarn_lock(ctx: FileContext) -> Iterator[Finding]:
    by_host: dict[str, list[str]] = defaultdict(list)
    insecure: list[str] = []
    missing: list[str] = []
    for block in re.split(r"\n\s*\n", ctx.text):
        header = block.strip().splitlines()[0] if block.strip() else ""
        if not header or header.startswith("#") or header.startswith("__metadata"):
            continue
        name = header.strip('"').split(",")[0].strip().strip('"')
        name = name.rsplit("@", 1)[0] if not name.startswith("@") else "@" + name[1:].rsplit("@", 1)[0]
        m = _YARN_RESOLVED.search(block)
        if not m:
            continue
        integrity = re.search(r"^\s+(integrity|checksum)\s", block, re.MULTILINE)
        _check_resolved(name, m.group(1).split("#")[0], integrity, by_host, insecure, missing)
    yield from _host_findings(ctx, by_host, insecure, missing)
