# Contributing

Thank you for helping. Keep changes small: one change, one pull request.

## Licence of contributions

cops is AGPL-3.0 with a commercial licence on request (`COMMERCIAL-LICENSE.md`). By opening a pull request you confirm that you wrote the change or have the right to submit it, and you grant PT. Efolusi Dunia Teknologi the right to distribute it under the AGPL-3.0 and under the commercial licence. Sign your commits with `git commit -s` (Developer Certificate of Origin).

## Before you open a pull request

```
make gate
```

The gate runs gofmt, `go vet`, the tests with the race detector, and the build. CI runs the same target.

## Rules

- Write the test first. A change without a test that fails before it and passes after it will be asked for one.
- No code from a project under another licence. The only code cops may link as a library is under MIT or Apache-2.0, added with a note in the pull request and, once it exists, the notices file.
- Never run another scanner as a program from cops.
- No real secrets, tokens or customer data in code, tests or issues. Test secrets are fake and clearly marked.
- Plain words, short sentences in docs and commit messages.

## Security problems

See `SECURITY.md`. Do not use public issues.
