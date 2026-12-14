# AGENTS.md

Rules for AI coding agents working in this repository.

## Build and check

- Go module `github.com/sgnd/cops`. Entry point `cmd/cops`.
- `make gate` runs gofmt check, `go vet`, `go test -race`, and the build. Run it before you say a change is ready.

## Commands

- The command table is `internal/cli/table.go`; the tier of each command is `internal/cli/tiers.go`. Add a command by adding a row to the table and its tier in the same change: a test fails for a command without a tier.
- Use only verbs the table has. The docs test fails when a Markdown file names a command that is not in the table.

## Rules

- One small change per pull request. Tests first.
- No legacy code: when you rename a command or flag, update every caller, doc and test in the same change. No aliases, no shims.
- cops is one scanner written from scratch. Never run another scanner as a program. Only MIT or Apache-2.0 code may be linked as a library.
- A secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Do not weaken a test, a gate or a policy to make a change pass.
- Do not change repository settings, CI permissions or release files unless the task says so.
- Public repository: no private details, personal data or internal paths in code, commits or pull request text.
- Commit author is the repository owner's configured identity. Stage files by path.
- Plain words. Names of files and folders follow their neighbours.
