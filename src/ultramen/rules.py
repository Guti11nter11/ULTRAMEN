"""Catalogue of every detection rule ULTRAMEN ships.

Rule IDs are stable: once published, an ID is never reused for a different
check, so users can safely reference them in ignore files and CI policies.
"""

from __future__ import annotations

from .models import Rule, Severity

S = Severity

# --- Dependencies (UM1xx) --------------------------------------------------

TYPOSQUAT = Rule(
    "UM101", "possible-typosquat", S.HIGH,
    "Dependency name is suspiciously close to a popular package.",
    "Verify the package is the one you intended. Typosquatted packages are a "
    "common vector for credential-stealing malware.",
    ("https://owasp.org/www-project-top-10-ci-cd-security-risks/CICD-SEC-03-Dependency-Chain-Abuse",),
)
DEP_CONFUSION_INDEX = Rule(
    "UM102", "extra-index-url", S.HIGH,
    "pip --extra-index-url merges a second index with PyPI, enabling dependency confusion.",
    "Use a single --index-url that proxies PyPI, or pin hashes with --require-hashes.",
    ("https://pip.pypa.io/en/stable/cli/pip_install/#cmdoption-extra-index-url",),
)
INSECURE_SOURCE = Rule(
    "UM103", "insecure-transport", S.HIGH,
    "A dependency or package index is fetched over plain HTTP.",
    "Use HTTPS so the package cannot be tampered with in transit.",
)
DIRECT_URL_DEP = Rule(
    "UM104", "direct-url-dependency", S.MEDIUM,
    "Dependency is installed from a URL, git repository or tarball instead of a registry.",
    "Prefer registry releases. If unavoidable, pin to an immutable commit SHA or hash.",
)
UNPINNED_DEP = Rule(
    "UM105", "unpinned-dependency", S.LOW,
    "Dependency has no version constraint, so any future (possibly compromised) release is accepted.",
    "Pin an exact version or use a lockfile with integrity hashes.",
)
MISSING_INTEGRITY = Rule(
    "UM106", "lockfile-missing-integrity", S.MEDIUM,
    "Lockfile entry has no integrity hash, so tampered tarballs are not detected.",
    "Regenerate the lockfile with a current package manager so every entry has an integrity field.",
)
UNEXPECTED_REGISTRY = Rule(
    "UM107", "lockfile-unexpected-registry", S.MEDIUM,
    "Lockfile resolves a package from a non-default registry host.",
    "Confirm the host is your trusted private registry; otherwise this may indicate lockfile injection.",
    ("https://snyk.io/blog/why-npm-lockfiles-can-be-a-security-blindspot-for-injecting-malicious-modules/",),
)
WILDCARD_VERSION = Rule(
    "UM108", "wildcard-version", S.MEDIUM,
    "Dependency accepts any version ('*', 'latest' or empty).",
    "Specify a semver range or exact version.",
)

# --- Install-time code execution (UM2xx) ----------------------------------

INSTALL_SCRIPT = Rule(
    "UM201", "install-lifecycle-script", S.LOW,
    "Package defines an install-time lifecycle script that runs automatically on install.",
    "Review what the script does. Consumers can use --ignore-scripts.",
)
REMOTE_EXEC = Rule(
    "UM202", "download-and-execute", S.CRITICAL,
    "Code downloads remote content and pipes it to a shell or interpreter.",
    "Never execute remote content at install or build time. Vendor and verify it instead.",
)
OBFUSCATED_EXEC = Rule(
    "UM203", "obfuscated-execution", S.HIGH,
    "Code decodes an encoded blob and executes it (eval/exec of base64, hex or char codes).",
    "Legitimate packages rarely need this. Decode the payload and audit it before trusting the package.",
)
SENSITIVE_FILE_ACCESS = Rule(
    "UM204", "sensitive-file-access", S.HIGH,
    "Install-time code reads credential stores (SSH keys, .npmrc, .pypirc, cloud credentials, browser data).",
    "Install scripts have no legitimate reason to read credentials. Treat as likely malicious.",
)
ENV_EXFIL = Rule(
    "UM205", "environment-exfiltration", S.HIGH,
    "Install-time code serialises the full environment and sends it over the network.",
    "Treat as likely credential theft. Remove the package and rotate secrets.",
)
SETUP_PY_NETWORK = Rule(
    "UM206", "setup-py-network-call", S.MEDIUM,
    "setup.py performs network or process calls at build/install time.",
    "Move to a static pyproject.toml build. Builds should be hermetic.",
)

# --- Secrets (UM3xx) -------------------------------------------------------

SECRET = Rule(
    "UM301", "hardcoded-secret", S.HIGH,
    "A credential appears to be committed to the repository.",
    "Revoke and rotate the credential immediately, then remove it from history.",
    ("https://docs.github.com/en/code-security/secret-scanning",),
)
PRIVATE_KEY = Rule(
    "UM302", "private-key", S.CRITICAL,
    "A private key is committed to the repository.",
    "Revoke the key, generate a new one, and purge it from git history.",
)

# --- GitHub Actions (UM4xx) -----------------------------------------------

GHA_UNPINNED = Rule(
    "UM401", "action-not-pinned-to-sha", S.MEDIUM,
    "Third-party action is referenced by a mutable tag or branch instead of a commit SHA.",
    "Pin to a full 40-character commit SHA and track updates with Dependabot.",
    ("https://docs.github.com/en/actions/security-guides/security-hardening-for-github-actions#using-third-party-actions",),
)
GHA_INJECTION = Rule(
    "UM402", "script-injection", S.CRITICAL,
    "Untrusted event data (issue titles, PR bodies, branch names...) is interpolated directly into a run script.",
    "Pass the value through an environment variable (env: TITLE: ${{ ... }}) and reference \"$TITLE\" in the script.",
    ("https://securitylab.github.com/resources/github-actions-untrusted-input/",),
)
GHA_PWN_REQUEST = Rule(
    "UM403", "pull-request-target-checkout", S.CRITICAL,
    "Workflow runs on pull_request_target and checks out the untrusted PR head, exposing secrets to fork code.",
    "Use the pull_request trigger, or never check out / execute PR code in a pull_request_target job.",
    ("https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",),
)
GHA_PERMISSIONS = Rule(
    "UM404", "excessive-permissions", S.MEDIUM,
    "Workflow grants write-all permissions, or defines no permissions block at all.",
    "Declare a top-level `permissions:` block with the minimum scopes (e.g. contents: read).",
)
GHA_CURL_BASH = Rule(
    "UM405", "workflow-download-and-execute", S.HIGH,
    "Workflow step pipes a remote script directly into a shell.",
    "Download, verify a checksum or signature, then execute.",
)
GHA_SELF_HOSTED_PR = Rule(
    "UM406", "self-hosted-runner-on-pr", S.HIGH,
    "Workflow triggered by pull requests runs on a self-hosted runner, so fork code can persist on your infrastructure.",
    "Use GitHub-hosted runners for untrusted PRs, or require approval for fork workflows.",
)
GHA_SECRETS_INHERIT = Rule(
    "UM407", "secrets-inherit", S.LOW,
    "Reusable workflow call passes all secrets with `secrets: inherit`.",
    "Pass only the specific secrets the called workflow needs.",
)

ALL_RULES: tuple[Rule, ...] = tuple(
    v for v in globals().values() if isinstance(v, Rule)
)
RULES_BY_ID: dict[str, Rule] = {r.id: r for r in ALL_RULES}
