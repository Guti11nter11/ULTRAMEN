"""Scanner registry. Each scanner exposes ``matches(rel) -> bool`` and ``scan(ctx)``."""

from . import github_actions, npm, pypi, secrets

ALL_SCANNERS = {
    "npm": npm,
    "pypi": pypi,
    "actions": github_actions,
    "secrets": secrets,
}
