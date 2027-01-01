# Contributing

Thank you for helping. Keep changes small: one change, one pull request.

## Licence of contributions

Cops is AGPL-3.0 with a commercial license on request ([`COMMERCIAL_LICENSE.md`](COMMERCIAL_LICENSE.md)). Contributors sign the [Contributor License Agreement](CLA.md) once, by a line in the pull request description; it lets the copyright holder license a contribution under both. Sign your commits too with `git commit -s` (Developer Certificate of Origin).

## Before you open a pull request

```
make gate
```

The gate runs gofmt, `go vet`, the tests with the race detector, the build, and the notices and licence check. CI runs the same target, and the tests with the race detector on Linux, Windows and macOS. `test (macos-15-intel)` is the required macOS check. The Apple silicon (arm64) tests run in their own workflow, `macos-arm64.yml`, on each push to main and by hand, not on pull requests: the hosted arm64 runners are scarce, and these tests are not a required check. A release still needs them: the release tool tags a commit only when the runs its push to main started are green. A run started by hand does not count, and a job that never got a runner is passed over only with a written reason, which the release notes then show. CI also runs `govulncheck` against the module, and `go.mod` pins the Go toolchain (`toolchain go1.27.5`) so every build and that check use one standard library. After the gate, CI runs the built program through its workflows on fixtures (`.github/scripts/built-binary-e2e.sh`, Linux only); a new command needs a check there, or the job fails.

A release does not run the macOS tests again: it reads them from the CI run on main of the tagged commit (`.github/scripts/macos-ci-passed.sh`) and stops unless `test (macos-15-intel)` passed there. Tag a commit only after its CI run on main is green. When a release stops, fix the cause (rerun CI on main, or wait for a runner) and use "Re-run failed jobs" on the release run. Once the build job has passed it does not run again, so the rerun tests and publishes the archives it built. "Re-run all jobs" would build them again.

The `secret-scan` workflow reads the new commits of every pull request, push to main and `v*` tag for secrets. It runs a pinned gitleaks in CI only; Cops itself never runs it. A finding fails the job, and the log names the rule, the file, the line and the commit, never the secret. Rotate a real secret at once: it is already on GitHub when the job fails. The scan reads each commit, so a later commit that removes the line does not clear the finding: open a new pull request from a branch without that commit. A made-up secret in a test needs a `gitleaks:allow` comment on its line in the commit that adds it. Do not add a gitleaks configuration file to the repository. The `gate` job also runs `cops blue check --skip dependency` on this repository and fails on any finding, so build a made-up secret in a test from parts: then no whole value stands in a file.

Two tests hold budgets, in `cmd/cops/budget_test.go`. `cops version` may take only a bounded time longer than an empty Go program on the same machine; it runs with the other tests, and `go test -short` skips it. Each release archive must stay under a size bound; that test needs the archives, so it runs only with `make budget`, which builds them with `make dist` and sets `COPS_DIST` to their folder. CI runs `make budget` too. A change that breaks a budget moves the bound in the same pull request, with the new measurement and the reason.

Before a release, a maintainer runs `sh scripts/mutation.sh --files <file.go>...` on the guard files that changed, to see whether the tests notice each small change to them. It runs on a maintainer's machine or in a private repository's CI, never in this repository's; CI here runs only the script's own tests (`scripts/mutation_test.sh`). A run that its time limit cut goes on when it is started again on the same commit; another commit starts from nothing, and a change that is not committed is neither tested nor kept. A change that leaves the behaviour as it was can be accepted in a private list (`MUTATION_ACCEPTED`), with a reason that someone else has read; the header of the script gives the form. A guard file that is added, renamed or split gets its lines in `scripts/mutation-targets.txt` in the same pull request.

## Rules

- Write the test first. A change without a test that fails before it and passes after it will be asked for one.
- No code from a project under another licence. The only code Cops may link as a library is under a licence on the allow list (see below).
- Never run another scanner as a program from Cops.
- No real secrets, tokens or customer data in code, tests or issues. Test secrets are fake and clearly marked.
- Plain words, short sentences in docs and commit messages.
- A commit subject and a pull request title start with the area they change, in lower case, then a colon and a space, such as `docs: add the public roadmap`.
- The output contract changes only by adding. What README.md names under "What v1.0.0 keeps stable" (commands, flags, JSON fields, exit codes and names) is pinned by tests: `internal/cli/contract_test.go` with the lists in `internal/cli/testdata`, and the tests of the gate rules, the count names, the fields of a place and the exit codes. Do not edit such a test to pass a rename or a removal: that change waits for a new major version. Before v1.0.0 a field may be removed, and the release notes name it.
- A command with no code behind it stays in the command table and answers `COMING_SOON`; help and `cops schema` leave it out until it is built.

## Adding a dependency

Cops links code of others only under MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause or ISC. These are permissive and compatible with the AGPL-3.0 and the commercial licence. The list and the reason are in `tools/notices/allow.go`.

1. Use the standard library first. Add a module only when it saves real work.
2. Add it with a pinned version (`go get example.com/mod@v1.2.3`), then `go mod tidy`. Commit `go.mod` and `go.sum`.
3. Run `make notices` and commit `THIRD_PARTY_NOTICES`. It lists every module of the tree, direct and indirect, with its licence text and copyright lines.
4. Run `make gate`. `make notices-check` reads every licence and NOTICE file in every folder of every module, and the SPDX headers of its source files. It fails when one of them names a licence that is off the allow list or not recognised, when a module has no licence file, when `go.sum` is missing or `go mod verify` fails, when a `vendor` folder, a `go.work` file or a `replace` directive is in use, and when the committed file is stale.
5. In the pull request, name the library, its version and licence, and say why Cops needs it.

A module that fails the check is not added. Do not edit the notices file or the allow list to make it pass; a change to the allow list, or to the list of licence fixtures beside it, is a policy change of its own.

## Security problems

See `SECURITY.md`. Do not use public issues.
