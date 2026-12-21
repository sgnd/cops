# AGENTS.md

Rules for AI coding agents working in this repository.

## Build and check

- Go module `github.com/sgnd/cops`. Entry point `cmd/cops`.
- `make gate` runs gofmt check, `go vet`, `go test -race`, the build, and the notices and licence check. Run it before you say a change is ready.

## Commands

- The command table is `internal/cli/table.go`; the tier of each command is `internal/cli/tiers.go`. Add a command by adding a row to the table and its tier in the same change: a test fails for a command without a tier.
- Use only verbs the table has. The docs test fails when a Markdown file names a command that is not in the table.
- A built command has a handler in `internal/cli/builtin.go` and a row in `usages` in `internal/cli/help.go`, which help prints; a test fails for one without the other. A command without a handler is left out of help and `cops schema`.

## Rules

- One small change per pull request. Tests first.
- No legacy code: when you rename a command or flag, update every caller, doc and test in the same change. No aliases, no shims.
- cops is one scanner written from scratch. Never run another scanner as a program. Only code under a licence on the allow list in `tools/notices/allow.go` (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC) may be linked as a library.
- A change that adds or updates a module runs `make notices` and commits `THIRD_PARTY_NOTICES` in the same change. Never edit that file or the allow list to make the check pass.
- A secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Do not weaken a test, a gate or a policy to make a change pass.
- Do not change repository settings, CI permissions or release files unless the task says so.
- The CI job in .github/workflows/ci.yml is named `gate`; the main ruleset requires that check, so never rename the job.
- Public repository: no private details, personal data or internal paths in code, commits or pull request text.
- Commit author is the repository owner's configured identity. Stage files by path.
- Plain words. Names of files and folders follow their neighbours.
