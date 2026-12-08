"""GitHub Actions workflow hardening checks."""

from __future__ import annotations

import re
from collections.abc import Iterator

import yaml

from .. import rules
from ..models import Finding, Severity
from .base import FileContext

# Event fields an external user can fully control.
UNTRUSTED_EXPR = re.compile(
    r"\$\{\{\s*("
    r"github\.event\.(issue\.(title|body)"
    r"|pull_request\.(title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|comment\.body|review\.body|review_comment\.body"
    r"|pages\.[^}]*\.page_name|commits\.[^}]*\.(message|author\.(email|name))"
    r"|head_commit\.(message|author\.(email|name))"
    r"|workflow_run\.(head_branch|head_commit\.message|display_title)"
    r"|discussion\.(title|body)|release\.(name|body))"
    r"|github\.head_ref"
    r")[^}]*\}\}"
)
PR_HEAD_REF = re.compile(
    r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref"
    r"|github\.event\.workflow_run\.head_(sha|branch)|refs/pull/"
)
CURL_PIPE = re.compile(r"\b(curl|wget)\b[^\n|;]*\|\s*(sudo\s+)?(ba|z)?sh\b")
SHA = re.compile(r"^[0-9a-f]{40}$")
FIRST_PARTY = ("actions/", "github/")


def matches(rel: str) -> bool:
    return bool(re.match(r"^(.*/)?\.github/workflows/[^/]+\.ya?ml$", rel)) or rel.endswith("action.yml") or rel.endswith("action.yaml")


def _triggers(doc: dict) -> set[str]:
    # YAML 1.1 parses the bare key `on` as boolean True.
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        return {on}
    if isinstance(on, list):
        return {str(x) for x in on}
    if isinstance(on, dict):
        return {str(k) for k in on}
    return set()


def _iter_steps(doc: dict) -> Iterator[tuple[str, dict, dict]]:
    """Yield (job_id, job, step) for workflows, and ("", {}, step) for composite actions."""
    jobs = doc.get("jobs")
    if isinstance(jobs, dict):
        for jid, job in jobs.items():
            if isinstance(job, dict):
                for step in job.get("steps", []) or []:
                    if isinstance(step, dict):
                        yield str(jid), job, step
    runs = doc.get("runs")
    if isinstance(runs, dict):
        for step in runs.get("steps", []) or []:
            if isinstance(step, dict):
                yield "", {}, step


class _LineFinder:
    """Map values back to line numbers; repeated values resolve in order."""

    def __init__(self, ctx: FileContext):
        self.ctx = ctx
        self.cursor: dict[str, int] = {}

    def __call__(self, needle: str) -> int | None:
        first = needle.strip().splitlines()[0] if needle.strip() else needle
        start = self.cursor.get(first, 1)
        ln = self.ctx.find_line(first, start)
        if ln is None:
            ln = self.ctx.find_line(first)
        if ln is not None:
            self.cursor[first] = ln + 1
        return ln


def scan(ctx: FileContext) -> Iterator[Finding]:
    try:
        doc = yaml.safe_load(ctx.text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        where = f" (line {mark.line + 1})" if mark else ""
        raise ValueError(f"invalid YAML{where}; workflow not analysed") from None
    if not isinstance(doc, dict):
        return

    find = _LineFinder(ctx)
    triggers = _triggers(doc)
    is_workflow = "jobs" in doc
    pr_like = triggers & {"pull_request", "pull_request_target", "issue_comment", "workflow_run"}

    # --- permissions ---------------------------------------------------------
    if is_workflow:
        top = doc.get("permissions")
        if top == "write-all":
            yield ctx.finding(rules.GHA_PERMISSIONS, "workflow grants `permissions: write-all`", ctx.find_line("write-all"), severity=Severity.HIGH)
        elif top is None:
            jobs = doc.get("jobs") or {}
            if isinstance(jobs, dict) and jobs and not all(isinstance(j, dict) and "permissions" in j for j in jobs.values()):
                yield ctx.finding(
                    rules.GHA_PERMISSIONS,
                    "no `permissions:` block: GITHUB_TOKEN gets the repository default, which may be read/write",
                    1,
                    severity=Severity.LOW,
                )
        jobs = doc.get("jobs") or {}
        if isinstance(jobs, dict):
            for jid, job in jobs.items():
                if not isinstance(job, dict):
                    continue
                if job.get("permissions") == "write-all":
                    yield ctx.finding(rules.GHA_PERMISSIONS, f"job '{jid}' grants `permissions: write-all`", find("write-all"), severity=Severity.HIGH)
                if job.get("secrets") == "inherit":
                    yield ctx.finding(rules.GHA_SECRETS_INHERIT, f"job '{jid}' passes all secrets to a reusable workflow", find("secrets: inherit"))
                if isinstance(job.get("uses"), str):
                    yield from _check_uses(ctx, find, job["uses"])
                runs_on = job.get("runs-on")
                labels = runs_on if isinstance(runs_on, list) else [runs_on]
                if pr_like & {"pull_request", "pull_request_target"} and any(isinstance(lb, str) and "self-hosted" in lb for lb in labels):
                    yield ctx.finding(rules.GHA_SELF_HOSTED_PR, f"job '{jid}' runs pull request code on a self-hosted runner", find("self-hosted"))

    # --- steps ---------------------------------------------------------------
    for jid, _job, step in _iter_steps(doc):
        uses = step.get("uses")
        if isinstance(uses, str):
            yield from _check_uses(ctx, find, uses)
            with_ = step.get("with") or {}
            if uses.startswith("actions/checkout") and triggers & {"pull_request_target", "workflow_run"}:
                ref = str((with_ or {}).get("ref", ""))
                if PR_HEAD_REF.search(ref):
                    trig = "pull_request_target" if "pull_request_target" in triggers else "workflow_run"
                    yield ctx.finding(
                        rules.GHA_PWN_REQUEST,
                        f"{trig} workflow checks out untrusted PR code ({ref.strip()})" + (f" in job '{jid}'" if jid else ""),
                        find(ref.strip()) or find("ref:"),
                    )
            if uses.startswith("actions/github-script") and isinstance(with_, dict):
                script = with_.get("script")
                if isinstance(script, str):
                    for m in UNTRUSTED_EXPR.finditer(script):
                        yield ctx.finding(rules.GHA_INJECTION, f"untrusted `{m.group(0)}` interpolated into github-script", find(m.group(0)))
        run = step.get("run")
        if isinstance(run, str):
            for m in UNTRUSTED_EXPR.finditer(run):
                yield ctx.finding(
                    rules.GHA_INJECTION,
                    f"untrusted `{m.group(0)}` interpolated into a shell script" + (f" in job '{jid}'" if jid else ""),
                    find(m.group(0)),
                )
            for m in CURL_PIPE.finditer(run):
                yield ctx.finding(rules.GHA_CURL_BASH, "remote script piped into a shell", find(m.group(0)))


def _check_uses(ctx: FileContext, find, uses: str) -> Iterator[Finding]:
    uses = uses.strip()
    if uses.startswith(("./", "docker://")) or "@" not in uses:
        if uses.startswith("docker://") and "@sha256:" not in uses:
            yield ctx.finding(rules.GHA_UNPINNED, f"container image `{uses}` is not pinned by digest", find(uses), severity=Severity.LOW)
        return
    ref = uses.rsplit("@", 1)[1]
    if SHA.match(ref):
        return
    first_party = uses.startswith(FIRST_PARTY)
    yield ctx.finding(
        rules.GHA_UNPINNED,
        f"`{uses}` uses mutable ref '{ref}'" + (" (GitHub-maintained)" if first_party else ""),
        find(uses),
        severity=Severity.LOW if first_party else None,
    )
