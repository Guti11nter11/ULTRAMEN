# Contributing to ULTRAMEN

Thanks for helping make open-source supply chains safer! All contributions are
welcome: code, rules, docs, false-positive reports and translations.

## Development setup

```bash
git clone https://github.com/Guti11nter11/ULTRAMEN && cd ULTRAMEN
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest            # full suite, including the stdlib false-positive regression
ruff check src tests
```

## Project layout

```
src/ultramen/
  rules.py            every rule: stable ID, severity, description, remediation
  patterns.py         install-time malware heuristics (shared by npm and PyPI)
  typosquat.py        edit-distance and look-alike detection
  data/popular.py     popular package lists used as typosquat targets
  scanners/           one module per ecosystem: matches(rel) + scan(ctx)
  engine.py           file walking, suppression, de-duplication
  report.py           text / json / sarif / markdown output
tests/                pytest suite (fixtures are built in tmp dirs)
examples/             intentionally vulnerable demo project
```

## Adding a detection rule

1. Add a `Rule` to `rules.py` with the next free ID in its group (UM1xx deps,
   UM2xx install code, UM3xx secrets, UM4xx Actions). **Never reuse or renumber IDs.**
2. Implement the check in the relevant scanner.
3. Add tests: at least one true positive **and** one realistic near-miss that must
   not be flagged.
4. Regenerate the docs: `ultramen rules --markdown > docs/RULES.md`.
5. Run `pytest`. The stdlib false-positive test must stay green.

## Rules of the road

- **Never commit live malware or real credentials.** Use defanged samples
  (`.invalid` domains, harmless payloads such as `console.log(1)`) and build
  token-shaped test strings at runtime (see `tests/test_secrets.py`).
- Prefer precision over recall: a noisy scanner gets uninstalled.
- Keep ULTRAMEN offline and dependency-light.

## Good first issues

- Extend `data/popular.py` with more high-download packages.
- pnpm (`pnpm-lock.yaml`) and Bun lockfile support.
- New ecosystems: Cargo, Go modules, RubyGems, Composer.
- More secret signatures (with near-miss tests).
- GitLab CI and CircleCI configuration checks.

## Pull requests

Keep PRs focused, describe the threat a new rule addresses (with a reference if
possible), and make sure CI passes. By contributing you agree your work is released
under the MIT license.
