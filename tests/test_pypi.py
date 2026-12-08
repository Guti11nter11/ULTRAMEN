from conftest import rule_ids

from ultramen.engine import scan_path


def test_requirements(project):
    root = project(
        {
            "requirements.txt": """
                # comment
                -r base.txt
                --extra-index-url https://internal.example/simple
                --index-url http://insecure.example/simple
                --trusted-host insecure.example
                reqeusts==2.0  # typo
                flask
                django>=4.2 ; python_version >= "3.10"
                pkg @ git+https://github.com/u/p.git@main
                pinned @ git+https://github.com/u/p.git@0123456789abcdef0123456789abcdef01234567
                -e git+https://github.com/u/editable.git#egg=editable
                -e .
                hashed==1.0 --hash=sha256:abc
            """
        }
    )
    ids = rule_ids(root)
    assert ids.count("UM102") == 1
    assert ids.count("UM103") == 2  # http index + trusted-host
    assert ids.count("UM101") == 1
    assert ids.count("UM105") == 1  # flask only
    assert ids.count("UM104") == 3


def test_requirements_filename_variants(project):
    root = project({"requirements-dev.txt": "flask\n", "constraints.txt": "flask\n", "docs/requirements.in": "flask\n"})
    assert rule_ids(root) == ["UM105"] * 3


def test_pyproject(project):
    root = project(
        {
            "pyproject.toml": """
                [build-system]
                requires = ["setuptools", "wheell"]

                [project]
                name = "demo"
                dependencies = ["requests>=2", "numpyy", "evil @ http://x.example/evil.tar.gz"]

                [project.optional-dependencies]
                dev = ["pytest"]

                [tool.poetry.dependencies]
                python = "^3.11"
                djangoo = "*"
                lib = { git = "https://github.com/u/lib.git" }

                [[tool.poetry.source]]
                name = "corp"
                url = "http://pypi.corp.example/simple"

                [tool.uv]
                extra-index-url = ["https://other.example/simple"]
            """
        }
    )
    ids = sorted(rule_ids(root))
    # wheell, numpyy, djangoo -> 3 typosquats; library deps never get UM105
    assert ids.count("UM101") == 3
    assert "UM105" not in ids
    assert ids.count("UM103") == 2  # http source + http direct url
    assert "UM108" in ids and "UM104" in ids and "UM102" in ids


def test_pipfile(project):
    root = project(
        {
            "Pipfile": """
                [[source]]
                url = "http://pypi.org/simple"
                verify_ssl = false
                name = "pypi"

                [packages]
                requests = "*"
                reqests = "==2.0"
            """
        }
    )
    ids = sorted(rule_ids(root))
    assert ids == ["UM101", "UM103", "UM103", "UM108"]


def test_setup_py(project):
    root = project(
        {
            "setup.py": """
                import base64, subprocess
                from setuptools import setup
                exec(base64.b64decode("cHJpbnQoMSk="))
                subprocess.run(["id"])
                setup(name="x", install_requires=["colourama", "requests"])
            """
        }
    )
    res = scan_path(root)
    ids = sorted(f.rule.id for f in res.findings)
    assert ids == ["UM101", "UM203", "UM206"]
    assert next(f for f in res.findings if f.rule.id == "UM101").line == 5


def test_invalid_toml_is_ignored(project):
    root = project({"pyproject.toml": "[project\nname="})
    assert rule_ids(root) == []
