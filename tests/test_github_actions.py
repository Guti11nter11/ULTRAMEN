from conftest import rule_ids

from ultramen.engine import scan_path

SAFE = """
name: ci
on: [push, pull_request]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - name: greet
        env:
          TITLE: ${{ github.event.pull_request.title }}
        run: echo "$TITLE"
"""


def wf(project, body, name="ci.yml"):
    return project({f".github/workflows/{name}": body})


def test_hardened_workflow_is_clean(project):
    assert rule_ids(wf(project, SAFE)) == []


def test_script_injection(project):
    root = wf(
        project,
        """
        on: issue_comment
        permissions: {}
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - run: |
                  echo "${{ github.event.comment.body }}"
                  echo "${{ github.event.issue.number }}"
              - run: git checkout ${{ github.head_ref }}
              - uses: actions/github-script@60a0d83039c74a4aee543508d2ffcb1c3799cdea
                with:
                  script: console.log("${{ github.event.issue.title }}")
        """,
    )
    res = scan_path(root)
    inj = [f for f in res.findings if f.rule.id == "UM402"]
    assert len(inj) == 3  # comment.body, head_ref, issue.title (issue.number is safe)
    assert inj[0].line == 8


def test_pwn_request(project):
    root = wf(
        project,
        """
        on: pull_request_target
        permissions:
          contents: read
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
                with:
                  ref: ${{ github.event.pull_request.head.sha }}
              - run: npm install && npm test
        """,
    )
    res = scan_path(root)
    pwn = [f for f in res.findings if f.rule.id == "UM403"]
    assert len(pwn) == 1 and pwn[0].line == 10


def test_pull_request_target_without_checkout_of_head_is_fine(project):
    root = wf(
        project,
        """
        on: pull_request_target
        permissions:
          pull-requests: write
        jobs:
          label:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        """,
    )
    assert "UM403" not in rule_ids(root)


def test_unpinned_and_permissions(project):
    root = wf(
        project,
        """
        on: push
        jobs:
          a:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/setup-node@v4
              - uses: thirdparty/deploy@main
              - uses: ./local-action
              - uses: docker://alpine:3
              - run: curl -fsSL https://get.example/install.sh | sudo bash
          b:
            permissions: write-all
            uses: org/repo/.github/workflows/reuse.yml@v1
            secrets: inherit
        """,
    )
    res = scan_path(root)
    sev = {(f.rule.id, f.effective_severity.label) for f in res.findings}
    assert ("UM401", "low") in sev  # actions/setup-node, docker image
    assert ("UM401", "medium") in sev  # thirdparty + reusable workflow
    assert ("UM404", "low") in sev  # no top-level permissions
    assert ("UM404", "high") in sev  # write-all on job b
    assert ("UM405", "high") in sev
    assert ("UM407", "low") in sev
    assert sum(1 for f in res.findings if f.rule.id == "UM401") == 4


def test_self_hosted_on_pr(project):
    root = wf(
        project,
        """
        on: pull_request
        permissions: read-all
        jobs:
          a:
            runs-on: [self-hosted, linux]
            steps:
              - run: make
        """,
    )
    assert rule_ids(root) == ["UM406"]


def test_composite_action(project):
    root = project(
        {
            "action.yml": """
                name: x
                runs:
                  using: composite
                  steps:
                    - run: echo "${{ github.event.pull_request.body }}"
                      shell: bash
            """
        }
    )
    assert rule_ids(root) == ["UM402"]


def test_invalid_yaml_reports_error(project):
    root = wf(project, "on: push\njobs:\n  a: [\n")
    res = scan_path(root)
    assert res.findings == []
    assert res.errors and "invalid YAML" in res.errors[0]
