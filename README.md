# 🛡️ ULTRAMEN

**Offline supply-chain security scanner for npm, PyPI and GitHub Actions.**

[![CI](https://github.com/Guti11nter11/ULTRAMEN/actions/workflows/ci.yml/badge.svg)](https://github.com/Guti11nter11/ULTRAMEN/actions/workflows/ci.yml)
[![Self-scan](https://github.com/Guti11nter11/ULTRAMEN/actions/workflows/self-scan.yml/badge.svg)](https://github.com/Guti11nter11/ULTRAMEN/actions/workflows/self-scan.yml)
![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12%20%7C%203.13-blue)
![License](https://img.shields.io/badge/license-MIT-green)

ULTRAMEN catches the attacks that hit open-source projects through their
*dependencies and pipelines*, not their own code. It needs no account, no API
key and no network access, runs in about a second on a typical repository, and
reports to your terminal, JSON, Markdown or **SARIF for GitHub code scanning**.

> 🇪🇸 [Leer en español](README.es.md)

## What it detects

| Area | Examples | Rules |
|---|---|---|
| **Typosquatting** | `axois` instead of `axios`, `reqeusts`, `c0lorama`, `@evil/lodash`, `requests-py` | UM101 |
| **Dependency confusion** | `--extra-index-url`, uv `extra-index-url` | UM102 |
| **Insecure sources** | `http://` indexes and tarballs, `--trusted-host`, `verify_ssl = false` | UM103 |
| **Unpinned and URL dependencies** | `github:user/repo`, `git+https://…@main`, `*`, `latest` | UM104–UM108 |
| **Lockfile tampering** | entries from unexpected registries, missing `integrity` (npm v1–v3, yarn) | UM106, UM107 |
| **Malicious install scripts** | `curl … \| sh`, `eval(atob(…))`, `exec(base64.b64decode(…))`, reading `~/.npmrc` or `~/.ssh`, sending `process.env` over the network | UM201–UM206 |
| **Leaked secrets** | GitHub, npm, PyPI, AWS, Stripe, Anthropic, OpenAI, Slack, **Discord webhooks and bots**, **Telegram bots**, private keys | UM301, UM302 |
| **GitHub Actions** | script injection, `pull_request_target` "pwn requests", actions not pinned to a SHA, `write-all`, self-hosted runners on PRs, `secrets: inherit` | UM401–UM407 |

ULTRAMEN **follows install hooks**: if `package.json` runs `node scripts/setup.js`
on `postinstall`, that file is audited as well. This is how real-world npm
malware (event-stream, ua-parser-js, the 2025 Shai-Hulud worm) hides.

See [docs/RULES.md](docs/RULES.md) for the full rule catalogue.

## Quick start

```bash
pip install git+https://github.com/Guti11nter11/ULTRAMEN
ultramen scan .
```

```text
$ ultramen scan examples/vulnerable-project
.github/workflows/triage.yml
   CRITICAL  UM403 pull-request-target-checkout:14
      pull_request_target workflow checks out untrusted PR code (${{ github.event.pull_request.head.sha }}) in job 'greet'
   CRITICAL  UM402 script-injection:18
      untrusted `${{ github.event.issue.title }}` interpolated into a shell script in job 'greet'
...
scripts/setup.js
   HIGH      UM204 sensitive-file-access:6
      references credential store '.npmrc' (invoked by 'postinstall' in package.json)
   HIGH      UM205 environment-exfiltration:7
      environment variables are collected in code that also makes network calls (invoked by 'postinstall' in package.json)

22 finding(s) in 6 files: 3 critical, 11 high, 5 medium, 3 low
```

Check a single package name before you install it:

```bash
ultramen check-name reqeusts --ecosystem pypi
# ⚠ 'reqeusts' looks like a typosquat of 'requests': edit distance 1 from popular package 'requests'
```

## GitHub Action

```yaml
# .github/workflows/ultramen.yml
name: Supply-chain scan
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
      - uses: Guti11nter11/ULTRAMEN@main # pin to a release SHA in production
        with:
          fail-on: high
      - uses: github/codeql-action/upload-sarif@51f77329afa6477de8c49fc9c7046c15b9a4e79d # v3.29.5
        if: always()
        with:
          sarif_file: ultramen.sarif
```

Findings appear in the **Security → Code scanning** tab and as annotations on pull
requests. A Markdown summary is added to the job page.

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Directory or file to scan |
| `fail-on` | `high` | `critical`, `high`, `medium`, `low` or `none` |
| `min-severity` | `low` | Hide findings below this level |
| `sarif-file` | `ultramen.sarif` | SARIF output path |
| `extra-args` | | Extra CLI flags, e.g. `--ignore-rule UM105` |

## pre-commit

```yaml
repos:
  - repo: https://github.com/Guti11nter11/ULTRAMEN
    rev: main # pin to a release tag
    hooks:
      - id: ultramen
```

## CLI reference

```text
ultramen scan [PATH] [-f text|json|sarif|markdown] [-o FILE]
                     [--fail-on SEVERITY|none] [--min-severity SEVERITY]
                     [--only npm|pypi|actions|secrets] [--ignore-rule ID]
                     [--summary-file FILE] [--no-color]
ultramen rules [--markdown]
ultramen check-name NAME --ecosystem npm|pypi
```

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage error.

## Suppressing findings

`.ultramenignore` at the scan root:

```gitignore
tests/fixtures/**          # ignore everything under a path
rule:UM105                 # disable a rule everywhere
rule:UM401 .github/**      # disable a rule under a path
```

Or inline, on the offending line:

```text
internal-reqeusts==1.0  # ultramen:ignore UM101
```

## Design principles

- **Offline and private.** Nothing leaves your machine. No telemetry, no API calls.
- **Low noise.** Install-time heuristics apply only to code that runs automatically
  on install, so ordinary application code that makes HTTP requests is not flagged.
  A regression test scans the whole CPython standard library on every CI run and
  requires **zero findings**; during development, 7,686 files of the standard library
  plus popular packages (cryptography, pandas, urllib3, httpx…) also scanned clean.
- **Secrets are never printed.** Every matched credential is redacted, so reports are
  safe to upload as CI artifacts.
- **Stable rule IDs** that you can rely on in CI policies.
- **One dependency** (PyYAML).

## Python API

```python
from ultramen import scan_path
from ultramen.models import Severity

result = scan_path("path/to/repo")
for f in result.at_or_above(Severity.HIGH):
    print(f.rule.id, f.path, f.line, f.message)
```

## Used by

- [COOKGROUP_FINAL / Koyrax](https://github.com/Guti11nter11/COOKGROUP_FINAL): Discord information bot for a ~1,000-member
  tickets, sneakers and collectibles community (Cloudflare Worker + 27 GitHub Actions workflows).
  Scanning it surfaced a monorepo false positive that is now fixed.

## Contributing

Contributions are very welcome, especially new detection rules, popular-package list
updates, false-positive reports and new ecosystems (pnpm, Cargo, Go, RubyGems). See
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities in ULTRAMEN itself
privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
