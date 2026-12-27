# Run it in CI and on commit

Cops already returns a pass-or-fail: exit code 0 when the gate passes, 9 when
it fails. This page wires that into a pipeline and into git, so Cops runs on
every change instead of only when someone remembers it.

Three pieces, each optional:

1. a [GitHub Action](#github-actions) and a [GitLab block](#gitlab-ci) that run
   `cops blue check` on each pull request and fail the build on a failed gate;
2. a [changed-files scope](#changed-files-scope) so a pull-request run reports
   only what the change touched;
3. [git hooks](#git-hooks) that scan for secrets before a commit and run the
   gate before a push.

## Where the Action lives

The reusable Action lives in this repository at `.github/actions/cops`, so it
is versioned with the CLI and needs no release of its own. Reference it by a
tag from another repository:

```yaml
- uses: sgnd/cops/.github/actions/cops@v1.1.0
```

or, inside this repository, by the local path `./.github/actions/cops`.

## GitHub Actions

This workflow runs on each pull request, checks only the files the pull request
changed, and uploads the report to code scanning. It keeps the token read-only
and grants write access only to the job that uploads findings.

```yaml
name: cops
on:
  pull_request:

permissions:
  contents: read

jobs:
  cops:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # only to upload the report to code scanning
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0 # the changed-files scope needs the base branch
          persist-credentials: false

      - name: List the changed files
        env:
          BASE_REF: ${{ github.base_ref }}
        run: git diff --name-only --diff-filter=d "origin/$BASE_REF...HEAD" >"$RUNNER_TEMP/changed.txt"

      - uses: ./.github/actions/cops
        with:
          version: v1.1.0
          changed-from: ${{ runner.temp }}/changed.txt
          format: sarif
          output: cops.sarif

      - name: Upload the report to code scanning
        if: always() && github.event.pull_request.head.repo.full_name == github.repository
        uses: github/codeql-action/upload-sarif@v3 # pin to a commit SHA for a repeatable run
        with:
          sarif_file: cops.sarif
```

Notes:

- The base reference is read through the `BASE_REF` environment variable and
  used as a shell variable, never pasted into the script with `${{ ... }}`, so
  a branch name cannot inject a command.
- The upload step runs only for a pull request from the same repository. A pull
  request from a fork has no write token, so it scans but does not upload, and
  no secret is exposed to a fork.
- SARIF output needs a Cops build with the `--format` and `--out` flags. Until
  that ships, drop the `format` and `output` inputs and the upload step; the
  gate still fails the build on a finding.

To run without the Action, install Cops and call it directly:

```yaml
      - name: Install Cops
        run: curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | COPS_VERSION=v1.1.0 sh
      - name: Check
        run: |
          cops blue check .
```

## GitLab CI

```yaml
cops:
  stage: test
  script:
    - curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | COPS_VERSION=v1.1.0 sh
    - git diff --name-only --diff-filter=d "origin/$CI_MERGE_REQUEST_TARGET_BRANCH_NAME"...HEAD >changed.txt
    - cops blue check . --changed-from changed.txt
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
```

A failed gate exits 9, which fails the job.

## Changed-files scope

A pull-request run is judged on what it added. Give `cops blue check` the list
of changed files with `--changed-from`:

```yaml
      - run: |
          cops blue check . --changed-from changed.txt
```

- Each line is one path, relative to the target, in a file (or `-` for standard
  input). Produce it with `git diff --name-only --diff-filter=d <base>...HEAD`.
- Cops reports and gates only findings in those files; a finding elsewhere is
  not shown and not gated.
- A kind that failed or left something out still fails the gate: its result
  cannot be trusted for the changed files either. Fetch the base branch
  (`fetch-depth: 0`) so the diff is complete.

## Git hooks

Opt-in hooks run Cops before a commit and before a push. Install them once:

```sh
sh tools/install-hooks.sh          # keeps any hook you already have
sh tools/install-hooks.sh --force  # replaces existing hooks
```

`cops` must be on PATH when the hooks run. Each hook makes a single call of
Cops:

- `pre-commit` scans the staged files for leaked secrets
  (`cops blue check --only secret --changed-from <staged>`). It blocks the
  commit when a secret is found.
- `pre-push` runs the gate on what the push adds, scoped to the files changed
  since the upstream branch. It blocks the push on a failed gate.

Remove the hooks by deleting `pre-commit` and `pre-push` from the repository's
hooks folder (`git rev-parse --git-path hooks`).
