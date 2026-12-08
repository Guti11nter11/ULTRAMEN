# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-08

### Added
- Scanners for npm (`package.json`, `package-lock.json` v1–v3, `yarn.lock`), Python
  (`requirements*.txt`, `pyproject.toml` incl. Poetry/uv, `Pipfile`, `setup.py`),
  GitHub Actions workflows and composite actions, and hard-coded secrets.
- 23 rules (UM101–UM407) covering typosquatting, dependency confusion, insecure
  transport, lockfile tampering, malicious install scripts, leaked credentials and
  workflow injection.
- Install-hook following: files invoked by npm lifecycle scripts are audited.
- Text, JSON, SARIF 2.1.0 and Markdown output.
- `.ultramenignore` and inline `ultramen:ignore` suppressions.
- Composite GitHub Action and pre-commit hook.
- npm/yarn workspace packages (monorepos) are recognised as local and not flagged.
