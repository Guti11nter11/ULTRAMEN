"""Python ecosystem: requirements*.txt, pyproject.toml, Pipfile, setup.py."""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Iterator

from .. import rules
from ..models import Finding, Severity
from ..patterns import scan_install_code
from ..typosquat import find_typosquat_target
from .base import FileContext

_REQ_NAME = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
_SETUP_NETWORK = re.compile(
    r"\b(urllib\.request|urlopen|requests\.(get|post)|http\.client|socket\.socket"
    r"|subprocess\.(run|call|Popen|check_output|check_call)|os\.system|os\.popen)\b"
)


def matches(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1]
    if name in ("pyproject.toml", "Pipfile", "setup.py"):
        return True
    return bool(re.match(r"^(.*requirements.*|constraints.*)\.(txt|in)$", name, re.IGNORECASE))


def scan(ctx: FileContext) -> Iterator[Finding]:
    if ctx.name == "pyproject.toml":
        yield from _scan_pyproject(ctx)
    elif ctx.name == "Pipfile":
        yield from _scan_pipfile(ctx)
    elif ctx.name == "setup.py":
        yield from _scan_setup_py(ctx)
    else:
        yield from _scan_requirements(ctx)


def _check_requirement(ctx: FileContext, req: str, line: int | None) -> Iterator[Finding]:
    """Check one PEP 508 requirement string (``name[extra] >=1 ; marker``)."""
    req = req.split(";", 1)[0].strip()
    if not req:
        return
    is_url = False
    if " @ " in req or re.match(r"^(git\+|https?://|hg\+|svn\+|bzr\+)", req):
        url = req.split(" @ ", 1)[-1].strip()
        if url.startswith("http://"):
            yield ctx.finding(rules.INSECURE_SOURCE, f"requirement fetched over plain HTTP: {url}", line)
        else:
            pinned = bool(re.search(r"@[0-9a-f]{40}\b|#sha256=", url))
            yield ctx.finding(
                rules.DIRECT_URL_DEP,
                f"requirement installed from URL: {url}" + ("" if pinned else " (not pinned to a commit or hash)"),
                line,
                severity=Severity.LOW if pinned else None,
            )
        name_part = req.split(" @ ", 1)[0] if " @ " in req else ""
        if not name_part:
            return
        req, is_url = name_part, True
    m = _REQ_NAME.match(req)
    if not m:
        return
    name, spec = m.group(1), m.group(3).strip()
    hit = find_typosquat_target(name, "pypi")
    if hit:
        target, why = hit
        yield ctx.finding(rules.TYPOSQUAT, f"'{name}' may be impersonating '{target}': {why}", line)
    if not spec and not is_url:
        yield ctx.finding(rules.UNPINNED_DEP, f"'{name}' has no version constraint", line)


def _scan_requirements(ctx: FileContext) -> Iterator[Finding]:
    for ln, raw in enumerate(ctx.text.splitlines(), start=1):
        line = re.sub(r"(^|\s)#.*$", "", raw).strip()
        if not line:
            continue
        if line.startswith(("-r", "-c", "--requirement", "--constraint")):
            continue
        if line.startswith("--extra-index-url"):
            yield ctx.finding(rules.DEP_CONFUSION_INDEX, "--extra-index-url mixes a second index with PyPI", ln)
            if "http://" in line:
                yield ctx.finding(rules.INSECURE_SOURCE, "package index uses plain HTTP", ln)
            continue
        if line.startswith(("--index-url", "-i ", "--find-links", "-f ")):
            if "http://" in line:
                yield ctx.finding(rules.INSECURE_SOURCE, "package index uses plain HTTP", ln)
            continue
        if line.startswith("--trusted-host"):
            yield ctx.finding(rules.INSECURE_SOURCE, "--trusted-host disables TLS verification for a host", ln)
            continue
        if line.startswith(("-e ", "--editable")):
            target = line.split(None, 1)[-1]
            if not target.startswith((".", "/", "file:")):
                yield from _check_requirement(ctx, target, ln)
            continue
        if line.startswith("-"):
            continue
        # strip --hash options that follow a requirement
        line = re.split(r"\s+--hash", line, maxsplit=1)[0]
        yield from _check_requirement(ctx, line, ln)


def _load_toml(ctx: FileContext) -> dict | None:
    try:
        return tomllib.loads(ctx.text)
    except tomllib.TOMLDecodeError:
        return None


def _dep_line(ctx: FileContext, req: str) -> int | None:
    m = _REQ_NAME.match(req)
    if m:
        return ctx.find_line_regex(rf"""^\s*["']?{re.escape(m.group(1))}\b""") or ctx.find_line(m.group(1))
    return None


def _scan_pyproject(ctx: FileContext) -> Iterator[Finding]:
    data = _load_toml(ctx)
    if data is None:
        return
    project = data.get("project", {}) or {}
    reqs: list[str] = list(project.get("dependencies", []) or [])
    for group in (project.get("optional-dependencies", {}) or {}).values():
        reqs.extend(group or [])
    for group in (data.get("dependency-groups", {}) or {}).values():
        reqs.extend(r for r in (group or []) if isinstance(r, str))
    build = data.get("build-system", {}) or {}
    for req in reqs:
        if isinstance(req, str):
            yield from _check_requirement_no_pin(ctx, req)
    for req in build.get("requires", []) or []:
        if isinstance(req, str):
            yield from _check_requirement_no_pin(ctx, req)

    tool = data.get("tool", {}) or {}
    poetry = tool.get("poetry", {}) or {}
    poetry_deps: dict = {}
    poetry_deps.update(poetry.get("dependencies", {}) or {})
    poetry_deps.update(poetry.get("dev-dependencies", {}) or {})
    for group in (poetry.get("group", {}) or {}).values():
        poetry_deps.update((group or {}).get("dependencies", {}) or {})
    yield from _check_table_deps(ctx, poetry_deps)

    sources = list(poetry.get("source", []) or []) + list((tool.get("uv", {}) or {}).get("index", []) or [])
    for src in sources:
        url = (src or {}).get("url", "")
        if isinstance(url, str) and url.startswith("http://"):
            yield ctx.finding(rules.INSECURE_SOURCE, f"package source uses plain HTTP: {url}", ctx.find_line(url))
    uv_extra = (tool.get("uv", {}) or {}).get("extra-index-url")
    if uv_extra:
        yield ctx.finding(rules.DEP_CONFUSION_INDEX, "uv extra-index-url mixes a second index with PyPI", ctx.find_line("extra-index-url"))


def _check_requirement_no_pin(ctx: FileContext, req: str) -> Iterator[Finding]:
    """Library metadata legitimately uses open ranges, so skip UM105 here."""
    for f in _check_requirement(ctx, req, _dep_line(ctx, req)):
        if f.rule is not rules.UNPINNED_DEP:
            yield f


def _check_table_deps(ctx: FileContext, deps: dict) -> Iterable[Finding]:
    """Poetry / Pipfile style ``name = "spec"`` or ``name = {git = ...}`` tables."""
    for name, spec in deps.items():
        if name.lower() == "python":
            continue
        line = ctx.find_line_regex(rf"^\s*[\"']?{re.escape(name)}[\"']?\s*=")
        hit = find_typosquat_target(name, "pypi")
        if hit:
            target, why = hit
            yield ctx.finding(rules.TYPOSQUAT, f"'{name}' may be impersonating '{target}': {why}", line)
        if isinstance(spec, str):
            if spec.strip() in ("*", ""):
                yield ctx.finding(rules.WILDCARD_VERSION, f"'{name}' accepts any version", line)
        elif isinstance(spec, dict):
            for key in ("git", "url", "file"):
                url = spec.get(key)
                if isinstance(url, str) and not url.startswith((".", "/")):
                    if url.startswith("http://"):
                        yield ctx.finding(rules.INSECURE_SOURCE, f"'{name}' fetched over plain HTTP", line)
                    else:
                        pinned = bool(spec.get("rev") and re.fullmatch(r"[0-9a-f]{40}", str(spec["rev"])))
                        yield ctx.finding(
                            rules.DIRECT_URL_DEP,
                            f"'{name}' installed from {url}" + ("" if pinned else " (not pinned to a commit SHA)"),
                            line,
                            severity=Severity.LOW if pinned else None,
                        )
            version = spec.get("version")
            if isinstance(version, str) and version.strip() == "*" and not any(k in spec for k in ("git", "url", "path", "file")):
                yield ctx.finding(rules.WILDCARD_VERSION, f"'{name}' accepts any version", line)


def _scan_pipfile(ctx: FileContext) -> Iterator[Finding]:
    data = _load_toml(ctx)
    if data is None:
        return
    for src in data.get("source", []) or []:
        url = (src or {}).get("url", "")
        line = ctx.find_line(url) if url else None
        if isinstance(url, str) and url.startswith("http://"):
            yield ctx.finding(rules.INSECURE_SOURCE, f"Pipfile source uses plain HTTP: {url}", line)
        if src.get("verify_ssl") is False:
            yield ctx.finding(rules.INSECURE_SOURCE, f"Pipfile source disables TLS verification: {url}", line)
    deps: dict = {}
    deps.update(data.get("packages", {}) or {})
    deps.update(data.get("dev-packages", {}) or {})
    yield from _check_table_deps(ctx, deps)


def _scan_setup_py(ctx: FileContext) -> Iterator[Finding]:
    for rule, ln, msg, snip in scan_install_code(ctx.text):
        yield ctx.finding(rule, f"setup.py: {msg}", ln, snip)
    for m in _SETUP_NETWORK.finditer(ctx.text):
        ln = ctx.text.count("\n", 0, m.start()) + 1
        yield ctx.finding(rules.SETUP_PY_NETWORK, f"setup.py calls '{m.group(0)}' during build/install", ln)
    # install_requires = ["reqests", ...]
    block = re.search(r"install_requires\s*=\s*\[(.*?)\]", ctx.text, re.DOTALL)
    if block:
        for sm in re.finditer(r"""["']([^"']+)["']""", block.group(1)):
            req = sm.group(1)
            ln = ctx.text.count("\n", 0, block.start(1) + sm.start()) + 1
            for f in _check_requirement(ctx, req, ln):
                if f.rule is not rules.UNPINNED_DEP:
                    yield f
