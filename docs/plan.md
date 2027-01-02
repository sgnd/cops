# Roadmap

Where Cops is going, what works today, and what comes next. The command line in this repository is free and open source. Each part below says whether it works today or is coming soon. There are no dates: a step is done when it works. The work is tracked in the [issues](https://github.com/sgnd/cops/issues).

## Goal

Cops is one command line for the security of what you build and run. It is for developers and small teams who ship their own code and run their own servers, and for the AI agents that work for them.

Many break-ins start with an old mistake: a key left in code or in the git history, a package with a known hole, a CI job with more power than it needs, an admin console that anyone on the internet can reach. Cops looks for those mistakes before someone else does. The goal is one list of findings, one report and one pass or fail for all of it.

Cops is one scanner, written from scratch. It does not wrap or run other scanners. It is built to read the rule formats and data that security teams already use, so their rules and data keep working with it. Today it reads the public advisory data in the OSV format; reading the rule files of other tools is coming soon.

Every check belongs to one of two teams:

| Team | Looks at | Touches someone's system |
|---|---|---|
| Blue | what you have, from the inside: code, secrets, packages and configuration | no: it reads files and settings |
| Red | a running system, from the outside, as an attacker would | yes: it sends requests, so it needs permission for each target |

A person and an AI agent use the same commands. An agent may run a check and read the fixes. It can never waive a finding or loosen the gate: only a person can. Cops runs on your own machine, with no account and no upload.

| Value | What it means for Cops |
|---|---|
| Open source, for transparency | The command line is AGPL-3.0. Every check is code you can read. |
| Self-hosted, for ownership | Cops runs on your machine and keeps its data in `~/.cops`. |
| Private, for protection | A blue check makes no network call. Your code and your findings stay on your machine unless you turn on AI (coming soon), and then only what you allow is sent. |
| Secure, for trust | A found secret's value is never printed or stored. A check that could not finish fails the gate. |
| Cloud, for convenience | Coming soon: the paid plan runs checks on a schedule and keeps the history. It is optional. |
| Commercial, for sustainability | A commercial licence for the command line is available on request. The paid plan (coming soon) is meant to pay for the work. |

## Works today

A tag `vX.Y.Z` of a commit on main makes a release: the gate runs and the macOS tests of that commit on main must have passed, then archives for macOS, Linux and Windows are built from the tagged commit and each is run on its own system, with `checksums.txt` and a build provenance attestation for each archive, and `install.sh` installs them (README, "Install"). You can also build Cops from source with Go and `make build`; the program is `bin/cops`.

| Command | What it does today |
|---|---|
| `cops blue check` | Checks a folder, the current one unless you name another, for leaked secrets; packages with known vulnerabilities or reported malware, from the lockfiles and manifests of Go, npm, pnpm, Yarn, Maven, pip, Composer and Cargo; Dockerfiles; GitHub Actions workflows; and GitLab CI files. With `--history` it also checks every version of every file in the git history and names the commit that held a secret. |
| `cops update --data` | Fetches the public advisory data that packages are looked up in: OSV, the list of vulnerabilities known to be exploited (CISA), and exploit scores (EPSS). It downloads whole files, so nobody learns which packages you have. |
| `cops red check HOST` | Asks the services on a short list of ports of one host what they are, one harmless question each, and a second one over TLS where the first gets no clear answer. It reports the services that should not be reachable, above all those that answer without a login. It also looks at the HTTPS service passively (the `web` and `tls` kinds): the TLS configuration (certificate validity and expiry, obsolete protocols, weak ciphers) and the response's security headers and content security policy. By default it tries no login, sends no attack payload, reads no data and changes nothing. With `--templates FOLDER` it also runs the data-only checks in a folder of open-format templates (http, tls, dns and tcp; a code or browser template is refused), inside the same permission and egress scope; `--rate` lowers their requests a second. |
| `cops red check HOST --mode active` | The proof-only active web checks: it proves common web weaknesses (reflected and DOM cross-site scripting, and a server misconfiguration) and stops there, reading no data out and changing nothing. It is opt-in: it runs only inside a saved permission marked active, which only a person may save (`cops red grant add HOST --active`). Under that permission an agent may run it too; without it everyone is refused. `--rate` lowers the requests a second, up to a fixed ceiling. It does not run together with `--templates`: run two checks. |
| `cops red domain discover HOST` | Maps the external attack surface of a domain from its TLS certificate and name resolution, reporting each discovered host as an asset. It runs under the same permission and egress scope as a red check; a discovered host outside the scope is reported as found, not checked, and needs its own permission. Discovery never widens the scope. |
| `cops version` | Prints the version of Cops and the commit it was built from. A build from source without a version says it is a development build. |
| `cops schema` | Lists the commands that work, with their safety tier. With `--coming-soon` it lists every command of the table, each marked built or not. |

- For Rust, a `Cargo.toml` is covered by the `Cargo.lock` beside it, or, when it declares no `[workspace]` itself and names no workspace elsewhere, by the lock beside the nearest `Cargo.toml` above it that declares `[workspace]`, when it is a member there: `exclude` does not leave it out, and `members` lists it or the lock names its package as one without a source, a name no other manifest there has; a crate that `cargo vendor` wrote is passed over when a `Cargo.lock` above it gives it, at that version, with a source; any other `Cargo.toml` is not checked and fails the gate.
- In a `Cargo.lock`, a crate counts as one of crates.io only by the two sources Cargo writes for it; any other source that names the crates.io index, and a source of a kind Cargo does not write, fails the gate.
- A blue check makes no network call. Without advisory data on the machine it fetches none: the package check is skipped, and the gate fails and says how to get the data.
- A red check of your own machine runs at once. For any other host it needs a permission. A person saves a scoped one with `cops red grant add HOST` (owned, or authorised until a date, with the addresses and CIDRs a check may reach); a red check then runs without asking, and the egress scope is enforced in the binary, so a check never reaches a host outside it. `cops red grant list` and `cops red grant remove HOST` manage them, person-only. With no saved permission a person may allow one run by typing the host name at the terminal; a program with no permission gets `NEEDS_PERSON`, and nothing is sent.
- The answer is one pass or fail: exit code 0 means passed, 9 failed. The gate fails on any secret, on a finding of severity high or critical, on a finding no one rated, on a vulnerability known to be exploited, and on a kind that was asked for and could not be checked in full. A check that did not finish is never reported as clean.
- A person at a terminal gets text; a program gets one JSON answer. The answer lists each kind it was asked to check, with how it went, the kinds left out with `--skip`, and the kinds that are coming soon.
- The value of a found secret is never printed or stored. The finding holds its kind, its place and a keyed fingerprint.
- A finding comes with a fix in words, such as the version to upgrade to. When the advisory lists no fixed version, the finding says so.
- Every other command of the command table already has its safety tier, and answers `COMING_SOON` until it is built (see "Commands coming soon"). The tier says what an agent may do: writing a waiver, for example, is for a person only.
- What v1.0.0 will keep stable, and what is experimental, is in the [README](../README.md#what-v100-keeps-stable).

What each check reads, and when it says it could not tell, is in the [README](../README.md#what-works-today).

## Commands coming soon

The command table holds more commands than work today. Each has its safety tier, answers `COMING_SOON` (exit 1) until it is built, is left out of help and of `cops schema`, and is not part of what v1.0.0 keeps stable. `cops schema --coming-soon` lists them all.

| Group | Names |
|---|---|
| Built-in | `list` `test` `config` |
| Cops's own | `credential` `group` `policy` `engine` `finding` `waiver` `report` |
| Across teams | `export` `import` `status` |
| About Cops | `agent` `audit` `doctor` |

Under the two teams, `check` is built, and on the red team the saved permissions `cops red grant add`, `list` and `remove`, and attack-surface discovery `cops red domain discover`, are built too. The blue team also has the types project, image, cloud and cluster, and the red team has the type site; those answer `COMING_SOON`. Plain synonyms: `ls` for `list`, `rm` for `remove`, and `cops help` for `cops --help`.

## Comes next

The groups come in this order. Each is named for what it does for you.

### 1. Close the ways in

Old keys and open services are what attackers try first.

- Whether a found key still works. It is off by default and a person starts it. Cops sends the key only to the provider that issued it, in one read-only call, and never prints it. It is the one step that sends a found secret anywhere.
- Packages of more package managers, with their advisory data.
- More of the outside view: admin consoles and AI gateways left with their default keys, security test consoles left open, and container registries that accept a push from anyone.

### 2. Make it usable

- Proof on every finding: each one says whether it was proven, only seen, or is likely, and how to repeat it. Only a check of Cops, which runs without AI, can mark a finding proven.
- Reports in the formats other tools read: SARIF, Markdown for a pull request comment, HTML, and a list of your packages (SBOM) as CycloneDX or SPDX.
- Git hooks and CI: a check of staged files before each commit, a gate on what a change touched before each push, and a recipe to copy for GitHub and GitLab.
- The first release, v1.0.0: one file to download, with no Go and no build. The release path in "Works today" makes it from a tag. Packages for Homebrew, apt and rpm, and winget come after it.
- A public score at each release: the same deliberately weak applications and repositories every time, with what Cops found, what it missed, its false alarms and the time it took. The misses are published too.

### 3. Servers and signs of a break-in

- A server checked from the inside, over a login that already works: weak settings, packages with known holes, secrets on disk. On the server Cops runs only commands that read. It copies nothing there and installs nothing.
- Signs of a break-in: programs that run from `/dev/shm` or from a deleted file, new scheduled jobs, services, sudo rules and SSH keys, coin miners, and what changed since the last run.
- Look again: a red finding stays open until a red check sees it closed, and the same hole is looked for on every other target you saved.

### 4. The web, with permission first

Permission per target, passive web and TLS checks, attack-surface discovery, open-format templates and the first active proof checks all work today (see "Works today"). What is left:

- Active checks for SQL injection, and more cross-site-scripting cases, for proof only, started by a person.
- Web and TLS checks that read more of the Nuclei template format, beyond the data-only http, tls, dns and tcp checks that work today. A template that would run code on your machine is refused.
- Access between accounts: with two test accounts of your own, Cops repeats the requests of one as the other, to find records and functions the second should not reach. By default it only reads.

### 5. AI and agents, on top of the checks

- Rules for insecure code that read the Semgrep rule syntax, for Go, JavaScript and TypeScript, and Python first.
- An MCP server, so an agent reaches the same commands with the same tiers.
- Your own agent looks for logic errors in your code and hands what it finds to Cops. Those count as likely until a check of Cops proves them.
- AI with your own key, off by default: it sorts findings, explains one, writes a patch or writes a summary. You can see exactly what would be sent before it is sent. The gate never reads the AI's verdict.

Only a proof that Cops can repeat without AI counts as proven. A hole that AI finds once becomes a check of Cops that runs on every change, without a model.

### Also on the list

Not yet placed in the order above:

- Your own secret rules and ignore file, in the Gitleaks format.
- Container images, read layer by layer, and their signatures.
- Cloud accounts and clusters, read-only; Terraform, Kubernetes, Helm and Compose files.
- Licences of packages against a list you allow, and packages that behave like malware before anyone reports them.
- Whether vulnerable code can be reached from yours, for Go first.
- A list of the cryptography a project uses, and which of it a quantum computer could break.
- Reports signed with a classical and a post-quantum signature together.
- The gate as a policy file in your repository, and waivers with a reason and an end date that only a person writes.
- A check of only what a change touched.
- The subdomains, live hosts and open ports of your domain, found from public sources. Probing them needs the same permission as a red check.
- Results of other tools, read into the same list of findings.
- Fixes as patches you or your agent can apply, written by Cops without AI.
- A skill for AI agents, with one step that installs it for each supported agent.

### What Cops will not do

Cops proves that a hole is there. It does not use it. These are left out on purpose:

- guessing passwords;
- moving from one machine to the next inside a network;
- planting a web shell, or opening a shell on a target;
- reading data out of a database;
- an attack that runs on its own, with no person who started it;
- tests that try to take a service down.

It never tests a system without permission.

## Paid plan

The command line stays open source and complete on its own: no check needs an account or the paid plan. The paid plan adds what needs a server or a phone. It is coming soon, and lives in separate, private repositories.

| What it adds | Where |
|---|---|
| Checks of your repositories, images and cloud accounts on a schedule, with alerts by email, chat or phone | Hosted service |
| History: trends, time to fix, many repositories on one screen | Web app |
| Team: assign findings, send them to an issue tracker, roles, and a second person who approves a waiver | Hosted service and web app |
| Reports for an auditor or a customer | Hosted service |
| Fixes written by AI without a key of your own, opened as a pull request | Hosted service |
| Your attack surface watched all the time, with an alert on a new subdomain or open port, after you prove the domain is yours | Hosted service |
| An alert on a new critical finding, and a waiver approved or refused from the phone | iPhone and iPad app |

No desktop app is planned: desk work goes in the web app.

## Cops and Toolips

Toolips is a sibling command line. Toolips looks up and converts one thing you name (a file, a token, a domain) and shows what it found; judging whether code, dependencies, secrets, configuration or a running service is safe is the job of Cops.

## How this file is kept

An item moves to "Works today" when it works on the main branch. An item that is put off stays here with the reason. The history of this file is in git.
