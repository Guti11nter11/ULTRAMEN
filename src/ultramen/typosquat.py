"""Typosquatting detection based on edit distance and common confusions."""

from __future__ import annotations

import re

from .data.popular import NPM_POPULAR, PYPI_POPULAR

_CONFUSABLES = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"})


def normalize_pypi(name: str) -> str:
    """PEP 503 normalisation: case-insensitive, runs of -_. are equivalent."""
    return re.sub(r"[-_.]+", "-", name).lower()


_PYPI_SORTED: tuple[str, ...] = tuple(sorted({normalize_pypi(p) for p in PYPI_POPULAR}))
_NPM_SORTED: tuple[str, ...] = tuple(sorted(NPM_POPULAR))


def damerau_levenshtein(a: str, b: str, limit: int = 3) -> int:
    """Optimal string alignment distance, with an early exit above ``limit``."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    prev2: list[int] | None = None
    prev = list(range(len(b) + 1))
    for i in range(1, len(a) + 1):
        cur = [i] + [0] * len(b)
        row_min = cur[0]
        for j in range(1, len(b) + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            cur[j] = min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
            if (
                prev2 is not None
                and i > 1 and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                cur[j] = min(cur[j], prev2[j - 2] + 1)
            row_min = min(row_min, cur[j])
        if row_min > limit:
            return limit + 1
        prev2, prev = prev, cur
    return prev[-1]


def _strip_separators(name: str) -> str:
    return re.sub(r"[-_.]", "", name)


def find_typosquat_target(name: str, ecosystem: str) -> tuple[str, str] | None:
    """Return ``(popular_name, reason)`` if ``name`` looks like a typosquat.

    ``ecosystem`` is ``"npm"`` or ``"pypi"``. Names that are themselves in the
    popular list are never flagged.
    """
    if ecosystem == "pypi":
        popular = _PYPI_SORTED
        candidate = normalize_pypi(name)
    elif ecosystem == "npm":
        popular = _NPM_SORTED
        candidate = name.lower()
    else:
        raise ValueError(f"unknown ecosystem {ecosystem!r}")

    if candidate in popular:
        return None

    # Scoped npm packages impersonating an unscoped popular one: @evil/lodash
    if ecosystem == "npm" and candidate.startswith("@") and "/" in candidate:
        bare = candidate.split("/", 1)[1]
        if bare in popular and len(bare) >= 4:
            return bare, f"scoped package re-using the name of popular package '{bare}'"

    stripped = _strip_separators(candidate)
    deconfused = candidate.translate(_CONFUSABLES)

    for target in popular:
        if len(target) < 4:
            continue
        if stripped == _strip_separators(target) and ecosystem == "npm":
            return target, "differs only by separators"
        if deconfused == target:
            return target, "uses look-alike characters (e.g. 0 for o, 1 for l)"
        limit = 1 if len(target) < 10 else 2
        if len(target) >= 5:
            d = damerau_levenshtein(candidate, target, limit)
            if 0 < d <= limit:
                return target, f"edit distance {d} from popular package '{target}'"
        # Popular name with a decoy Python affix: requests-py, python-requests
        for affix in ("-py", "py-", "python-", "-python"):
            if candidate in (target + affix, affix + target) and len(target) >= 5:
                return target, f"popular name '{target}' with decoy affix '{affix}'"
    return None
