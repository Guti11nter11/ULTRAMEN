"""Secrets are assembled at runtime so this repository never contains a
string that matches a real token format (keeps push protection quiet)."""

import pytest
from conftest import rule_ids

from ultramen.engine import scan_path
from ultramen.scanners.secrets import redact, shannon_entropy

J = "".join

CASES = [
    ("AWS", J(["AKIA", "Q3EGRZ7NV4XKJ2BW"])),
    ("GitHub", J(["ghp_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"])),
    ("npm", J(["npm_", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6"])),
    ("Stripe", J(["sk_", "live_", "51HqLyjWDarjtT1zdp7dcXyZ9"])),
    ("Discord webhook", J(["https://discord.com/api/", "webhooks/123456789012345678/", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6kL9nP2rS5uV8xA1cD4"])),
    ("Telegram", J(["1234567890:", "AA", "Hk3mN5pQ8sT1vW4yZ7bC0eF3hJ6kL9nP2"])),
    ("Slack", J(["xox", "b-1234567890-", "aB3dE6gH9jK2"])),
    ("Anthropic", J(["sk-ant-", "api03-", "aB3dE6gH9jK2mN5pQ8sT1vW4yZ7bC0eF3hJ6" * 3])),
]


@pytest.mark.parametrize("label,secret", CASES, ids=[c[0] for c in CASES])
def test_detects_and_redacts(project, label, secret):
    root = project({"config.js": f'const token = "{secret}";\n'})
    res = scan_path(root)
    assert [f.rule.id for f in res.findings] == ["UM301"], label
    assert secret not in (res.findings[0].snippet or "")
    assert secret not in res.findings[0].message


def test_private_key(project):
    header = J(["-----BEGIN ", "OPENSSH PRIVATE KEY-----"])
    root = project({"deploy_key": f"{header}\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n"})
    res = scan_path(root)
    assert [f.rule.id for f in res.findings] == ["UM302"]
    assert res.findings[0].effective_severity.label == "critical"


def test_generic_high_entropy(project):
    root = project({"settings.py": 'API_KEY = "Zk8#qP2$wL9!xV4mN7tR"\n'})
    assert rule_ids(root) == ["UM301"]


@pytest.mark.parametrize(
    "line",
    [
        'password = "changeme123456"',
        'api_key = "your_api_key_here"',
        'token = os.environ["TOKEN"]',
        'secret = "${SECRET_FROM_ENV}"',
        'password = "aaaaaaaaaaaaaaaa"',  # low entropy
        J(['const k = "AKIA', 'IOSFODNN7EXAMPLE";']),  # AWS docs example key
    ],
)
def test_placeholders_ignored(project, line):
    root = project({"app.py": line + "\n"})
    assert rule_ids(root) == []


def test_lockfiles_and_binaries_skipped(project, tmp_path):
    secret = J(["AKIA", "Q3EGRZ7NV4XKJ2BW"])
    root = project({"yarn.lock": secret + "\n"})
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01" + secret.encode())
    assert rule_ids(root) == []


def test_helpers():
    assert redact("short") == "*****"
    r = redact("abcdefghijklmnopqrstuvwxyz")
    assert r.startswith("abcd") and "efgh" not in r
    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("abcd") == 2.0


def test_url_credentials(project):
    root = project(
        {
            "a.py": 'DB = "postgresql://svc:Xk82jfLq0pZ@prod-db.internal.corp:5432/app"\n',
            "b.py": 'DB = "postgresql://postgres:postgres@localhost:5432/app"\n',
            "c.py": '# "https://username:password@host.com:80/path"\n',
        }
    )
    res = scan_path(root)
    assert [(f.path, f.rule.id) for f in res.findings] == [("a.py", "UM301")]
    assert "Xk82jfLq0pZ" not in res.findings[0].snippet
    assert res.findings[0].snippet.startswith('DB = "postgresql://svc:')


def test_private_key_header_constant_not_flagged(project):
    header = J(["-----BEGIN ", "OPENSSH PRIVATE KEY-----"])
    root = project({"parser.py": f'_SK_START = b"{header}"\n_SK_END = b"-----END"\n'})
    assert rule_ids(root) == []
