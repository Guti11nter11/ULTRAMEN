import pytest

from ultramen.typosquat import damerau_levenshtein, find_typosquat_target, normalize_pypi


@pytest.mark.parametrize(
    "a,b,d",
    [("kitten", "sitting", 3), ("axios", "axois", 1), ("lodash", "lodash", 0), ("abc", "acb", 1), ("", "abc", 3)],
)
def test_distance(a, b, d):
    assert damerau_levenshtein(a, b, limit=5) == d


def test_distance_early_exit():
    assert damerau_levenshtein("a" * 50, "b" * 50, limit=2) == 3


@pytest.mark.parametrize(
    "name,eco,target",
    [
        ("axois", "npm", "axios"),
        ("lodahs", "npm", "lodash"),
        ("expres", "npm", "express"),
        ("@evil/lodash", "npm", "lodash"),
        ("reqeusts", "pypi", "requests"),
        ("numpyy", "pypi", "numpy"),
        ("requests-py", "pypi", "requests"),
        ("pand4s", "pypi", "pandas"),
        ("c0lorama", "pypi", "colorama"),
        ("beautifulsoup", "pypi", "beautifulsoup4"),
    ],
)
def test_flags_typosquats(name, eco, target):
    hit = find_typosquat_target(name, eco)
    assert hit is not None and hit[0] == target


@pytest.mark.parametrize(
    "name,eco",
    [
        ("react", "npm"),
        ("preact", "npm"),
        ("my-company-internal-tool", "npm"),
        ("requests", "pypi"),
        ("Requests", "pypi"),
        ("python_dateutil", "pypi"),  # PEP 503 equivalent of python-dateutil
        ("pytest-xdist", "pypi"),
        ("starlette-context", "pypi"),
        ("vue", "npm"),
    ],
)
def test_does_not_flag_legit(name, eco):
    assert find_typosquat_target(name, eco) is None


def test_normalize():
    assert normalize_pypi("Python__Dateutil") == "python-dateutil"


def test_unknown_ecosystem():
    with pytest.raises(ValueError):
        find_typosquat_target("x", "cargo")
