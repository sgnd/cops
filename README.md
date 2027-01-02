<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/cops-logo-dark.svg">
    <img src="docs/cops-logo.svg" alt="Cops" width="88" height="88">
  </picture>
</div>

# Cops

One local command line for DevSecOps, for people and AI agents.

## What it is

Cops is one scanner written from scratch. It does not wrap or run other scanners. It reads data and rule formats that security teams already use: OSV advisories and templates in the open format today, the rule files of other scanners later (the table below says which). You get one list of findings, one report and one pass or fail, on your own machine, with no account and no upload.

## Two teams

Every check belongs to one of two teams. The team is the first word of the command.

| | Blue team | Red team |
|---|---|---|
| Looks | from the inside, at what you have | from the outside, at a running target, as an attacker would |
| Touches someone's system | no: it reads files and settings | yes: it sends requests, so it needs permission for that target |
| Who may start it | you or your AI agent | you. An agent may only check a target you gave permission for |

| Team | Area | Works today | Coming soon |
|---|---|---|---|
| Blue | Code and secrets | leaked credentials, in files and in the git history; packages with known vulnerabilities or reported malware, from OSV advisories | insecure code, with the Semgrep rule syntax; packages that behave like malware before anyone reports them; licences of packages; your own Gitleaks rule files |
| Blue | Infrastructure, from the inside | misconfiguration in Dockerfiles, GitHub Actions workflows and GitLab CI files | CVEs in servers, images and clusters, from OSV and distribution advisories; weak server settings; cloud accounts; Rego checks |
| Red | Web applications | TLS problems, and missing or weak security headers and content security policy; reflected and DOM XSS and a server misconfiguration, with `--mode active`; the http, tls, dns and tcp checks of templates in the Nuclei format, with `--templates` | SQL injection, SSRF and other web weaknesses; more of the Nuclei template format; OpenAPI descriptions |
| Red | Attack surface | the hosts and subdomains that the TLS certificate of your domain names, and whether those you permit answer; exposed services on a short list of ports of one host | subdomains from certificate transparency and public sources; more open ports; endpoints |

Both teams share one list of findings and one gate, pass or fail, today. A policy file of your own, and reports in the formats other tools read (SARIF, CycloneDX, SPDX and VEX), are coming soon. Until then a program reads the JSON answer. Which rule sets and data Cops may ship is decided by their licences and is still being read.

## Install

On Linux or macOS:

```sh
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/sgnd/cops/main/install.sh | sh
```

The script downloads the archive for your system — the newest release, or, until v1.0.0 is out, the newest release candidate (every release so far is a candidate, `vX.Y.Z-rc.N`, so the script installs that) — checks its SHA-256 against the release's `checksums.txt`, refuses it when they differ, and puts `cops` in `~/.local/bin`. Set `COPS_VERSION=vX.Y.Z-rc.N` to pin a candidate, `COPS_VERSION=v1.0.0` for that release once it is out, and `COPS_INSTALL_DIR=DIR` for another folder. Each goes before `sh`, at the end of the line: `| COPS_VERSION=vX.Y.Z-rc.N sh`. To get a newer version later, run the line again, with the same `COPS_INSTALL_DIR` if you set one, as without it a second copy lands in `~/.local/bin`; `cops update` does not do it yet, and says how. To read the script first, download it, read it, then run it with `sh install.sh`.

On Windows, download `cops_windows_amd64.zip` from the [releases](https://github.com/sgnd/cops/releases) and put `cops.exe` in a folder on your `PATH`.

From source, with the Go version that `go.mod` names: `make build`; the program is `bin/cops`, and its `cops version` says it is a development build.

Packages for Homebrew, apt and rpm, and winget come later; there is no command for them yet.

### Check a download

Each release has archives for macOS (arm64, amd64), Linux (arm64, amd64) and Windows (amd64), and `checksums.txt` with the SHA-256 of each. In the folder you downloaded to:

```sh
sha256sum --ignore-missing -c checksums.txt          # Linux
shasum -a 256 --ignore-missing -c checksums.txt      # macOS
```

`checksums.txt` comes from the same release as the archives, so it shows that a download is whole, not who made it. For that, every archive has a build provenance attestation, signed by the release workflow of this repository when it built the archive from a tag. With the [GitHub CLI](https://cli.github.com):

```sh
gh attestation verify cops_linux_amd64.tar.gz --repo sgnd/cops --signer-workflow sgnd/cops/.github/workflows/release.yml
```

It passes only for an archive that `.github/workflows/release.yml` of `sgnd/cops` built; the attestation records the tag and the commit it was built from, and `cops version` names them too. The program in the archive is built with `-trimpath` and without a build ID, so the same commit and Go version give the same program.

### Uninstall

There is no command for it: Cops is one program and one folder. Delete these by hand.

| What | Where |
|---|---|
| The program | `~/.local/bin/cops`, or `cops` in the folder you gave as `COPS_INSTALL_DIR`; on Windows, `cops.exe` where you put it |
| The key for the ids of found secrets | `~/.cops/secret-id.key`, and any `~/.cops/secret-id.key.*` a stopped run left |
| Saved red permissions | `~/.cops/grants.json`, `~/.cops/grants.json.lock`, and any other `~/.cops/grants.json.*` a stopped run left |
| Advisory data | the folder `~/.cops/data` |

On Linux and macOS, with the default folders:

```sh
rm ~/.local/bin/cops
rm -r ~/.cops
```

Deleting only the program leaves `~/.cops` behind. On Windows that folder is `%USERPROFILE%\.cops`. If you ever set `COPS_HOME`, the folder it named has a second `secret-id.key`, and may have its own `grants.json`, `grants.json.lock` and `data`, and `secret-id.key.*` or `grants.json.*` files that a stopped run left: delete those there by name, as the folder may hold files of yours. If you added a `PATH` line to your shell's startup file for Cops, take it out too.

The key cannot be made again. After it is gone, a new install makes another one, and the same secret then gets another `id`, so it no longer matches the `id` in a report you saved. The secrets themselves are not in the key or in that folder. Deleting `grants.json` removes every saved red permission.

## First steps

```sh
cops version          # what you installed
cops update --data    # fetch the advisory data, once
cops blue check       # check the folder you are in
```

The first `cops blue check` on a machine without advisory data fails the gate, because Cops has no data to look packages up in. Fetch the data once with `cops update --data`, or leave the package check out on purpose with `--skip dependency`; the answer then names it as left out.

## What works today

| Command | What it checks |
|---|---|
| `cops blue check` | the current folder, or the one you name: leaked secrets, Go, npm, Maven, Python, Composer and Rust packages with known vulnerabilities, Dockerfiles, GitHub Actions workflows, GitLab CI files |
| `cops update --data` | nothing: it fetches the public data that packages are looked up in |
| `cops red check HOST` | services of that host that others can reach, and the HTTPS service passively (TLS configuration, security headers and content security policy). Shown to answer without a login: Docker, Redis, the Kong admin API, Prometheus, Kafka, Elasticsearch, MongoDB, the kubelet. Shown to be reachable only, login not tested: etcd, MySQL, PostgreSQL, RabbitMQ, Grafana, Argo CD, Keycloak, Portainer, SonarQube, MinIO |
| `cops red domain discover HOST` | the external attack surface of that domain: it resolves the target, reads the names its TLS certificate lists, and reports each discovered host as an asset. A discovered host inside the permitted scope is an asset you may check; one outside it is reported as found, not checked, and needs its own permission. Discovery never widens the scope and never reaches a host you did not allow |
| `cops version` | nothing: it prints the version of Cops and the commit it was built from, or says it is a development build |
| `cops schema` | nothing: it lists the commands that work, with their safety tier |

The blue and red checks and discovery take `--only`, `--skip` and `--timeout`; the blue check also takes `--history` and `--advisories`, and the red check `--templates`, a folder of open-format templates (the YAML format security teams already use) whose data-only checks — http, tls, dns and tcp, with matchers and extractors — run beside the built engines, inside the same permission and egress scope, and `--mode` and `--rate` (see active web proof, below). A template is data: a code or browser template is refused, a protocol the engine does not run is refused, and a template reaches only the one host the permission allows. A template may ask only for what Cops carries out: `http` over HTTPS on port 443, with `path`, `headers` and the methods GET, HEAD and OPTIONS, and no body; `ssl`, one TLS handshake with port 443; `tcp` on port 443 with text `inputs`; `dns` questions of type A for the names in `name`; matchers of type `word`, `regex`, `status`, `size` and `binary`, at least one for each request; and extractors of type `regex`, `kval` and a simple `json` path. One that asks for more, such as `raw` requests, `payloads`, `redirects: true`, `variables`, another method in a header or in the query, another host or another port, is refused whole, as part of it would read as done when it was not. `--templates` and `--mode active` do not run together: run two checks. `--only` and `--skip` hold for templates too. Template files that are refused are counted, and the first five are named in the notes with the reason. A run of templates or active checks that stops at a limit keeps what it found, names the limit, and fails the gate with `kind-incomplete`. So does a run in which every page that answered was a refusal or an error (see `refused` under "Counts"), as nothing of the application was tested. A refusal that answers a template is a result and not one of these: the template matched on that page, or the page is a 401 or 403 and the template has a `status` matcher, as one that asks whether a page opens without a sign-in. A 403 is such a result only when the same run also got a page that is no refusal, from a template or as the start page of the passive check (a redirect or a 404 is enough), as a filter in front of the whole site answers 403 too. A filter that lets the start page through and blocks the rest shows only in the note on `refused`. For the active checks the script probes decide this, not the one `OPTIONS` request. Cops asks for plain pages (`Accept-Encoding: identity`) and does not unpack a compressed one: when nothing was found in it, it counts as `not_seen` and as `compressed`, and fails the gate the same way. `--help` after a command names its flags, for example `cops blue check --help`. The answer ends with what was not checked.

- **Blue** makes no network call. It looks packages up in advisory data on your machine; without that data the kind is skipped and the gate fails, and the answer says what to do (see "First steps" and "Advisory data").
- **Packages** are read from `go.mod`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `composer.lock`, `Cargo.lock`, the requirements files of pip (`requirements*.txt`, with the files they name by `-r` and `-c` inside the folder) and `pom.xml`. A package that is malware is critical, stands at the top, and its fix says to replace the secrets of every machine that installed it. A vulnerability says whether it is known to be exploited (CISA) and how likely that is (EPSS). A Go advisory that names a package, such as `example.com/mod/pkg`, is matched to the module that holds it, the one with the longest path, and its finding has confidence `medium`; where the path may as well be a module of its own, the advisory is counted as `unreadable`, which fails the gate. An advisory that names a package and no version that fixes the flaw is not reported for every later version: no upgrade would clear it, and it may be about another module. Many such advisories say that the versions known to be affected are `< X`. They are reported below X, and from X on nothing is said: X is not known to be affected, which is no proof of a fix. Where an advisory gives no such version, or gives `<= X` and the version is a later one, it is not reported, a note names it and `no_end` counts it; the gate does not fail for it. An advisory that leaves out the `/v2` of a module's path is not matched to that module. The Go standard library and the toolchain are checked at the Go release `go.mod` names, the later of its `go` line and its `toolchain` line. A machine may have a newer Go, and only the `go` line is enforced: a build with `GOTOOLCHAIN=local`, which the official Go container images set, ignores the `toolchain` line and may use an older Go than Cops checked. All that is known of that release is one finding for each `go.mod`, of the rule `go-release` and confidence `low`. It gives the number of advisories, the ID when there is only one, and the lowest release that is clear of all of them, and its `id` changes when that release does. When an advisory has no fix yet, it gives the lowest release that is clear of the others and how many stay, and its `id` changes when those do. The advisories can be read at <https://pkg.go.dev/vuln/>; `govulncheck` also says which of them the code reaches. From Go 1.21 on, a `go` line without a third number, such as `go 1.22`, names no release; without a `toolchain` line Go itself is then not checked, which a note says and `go_unknown` counts, and the gate does not fail for it. Neither is an advisory reported that begins with a later Go than `go.mod` names. Maven has no lockfile, so `pom.xml` gives the dependencies it declares, with their versions from its properties, from parent poms inside the folder and from the `.mvn` folders that apply to it; a dependency of a dependency is not known. Which profiles of a pom are active is decided where it is built, so the version each profile gives is reported as well. A requirement of pip counts when it pins a version with `==`; the file is read with pip's own rules for lines, comments and options, and a requirement that holds a `${VARIABLE}` is unresolved. In `Cargo.lock` (lock versions 1 to 4) a crate is a package of crates.io when its source is one of the two that Cargo writes for crates.io, `registry+https://github.com/rust-lang/crates.io-index` or `sparse+https://index.crates.io/`; any other source that names the crates.io index, and a source of a kind Cargo does not write, fails the gate, and a crate from git, from a registry on another host or by path, and the project's own crates, are counted as not from a registry and are not looked up. A `Cargo.toml` is covered by the `Cargo.lock` beside it, or, when it declares no `[workspace]` itself and names no workspace elsewhere, by the lock beside the nearest `Cargo.toml` above it that declares `[workspace]`, when it is a member there: `exclude` does not leave it out, and `members` lists it or the lock names its package as one without a source, a name no other manifest there has; a crate that `cargo vendor` wrote is passed over when a `Cargo.lock` above it gives it (see "What Cops reads beside the manifest"); any other `Cargo.toml`, and one whose `[workspace]` Cops cannot tell for sure, is not checked and fails the gate. A note names the first ten files that were not checked (`unsupported`) and says what to do. A dependency with no version Cops can tell (a range, `LATEST`, an unpinned requirement, a branch, a version a parent or BOM outside the folder manages) is shown as `unresolved`, is not checked, and fails the gate, so it never looks safe. The settings files and folders read beside a lockfile or a pom, and when they make it unresolved, are in the next section. Other lockfiles and manifests, such as those of Bun, Poetry, uv, Pipenv, Gradle and Bundler, are not read yet and fail the gate. So does a lockfile in another form than its package manager writes: the readers are meant to refuse it. Malware that nobody has reported yet is not found.
- **Secrets** are looked for in the files of the folder, those of a Python virtual environment too. Named rules find AWS access key IDs, Google Cloud API keys, GitHub tokens (classic and fine-grained), private key blocks, Slack tokens, Stripe secret and restricted keys, the password in a database or queue URL (`postgres`, `mysql`, `mariadb`, `mongodb`, `redis`, `amqp`), OpenAI project, service account and admin keys, npm tokens, a JSON Web Token after `Authorization: Bearer`, SendGrid keys, Twilio API key SIDs, and Azure storage account keys (`AccountKey=`). The generic rule, `generic-secret-assignment`, finds a value of 16 to 128 characters with more than 3.5 bits of entropy per character, assigned to a name that says secret, token, password, passwd, pwd, auth, API key or access key. It lets through a placeholder, a value that reads as a name, a path or a list of words (parts joined by `.`, `_`, `-` or `/`, made of words of at most 15 small letters, where a word that follows another in the same part starts with a capital, with at most three digits at the end, as `process.env.AWS_S3_KEY` or `mighty-jungle-wombat-42`), and a value whose name is a file name, as a lockfile keeps the hash of `tokens.json`; those are counted `allowed`. A second generic rule, `generic-passphrase`, finds a passphrase the first lets through: four or more such words joined by `-` or `_`, assigned to a name that ends in password, passwd, pwd or secret. The findings of both generic rules have confidence `low`, those of a named rule `medium`. When a generic and a named rule report the same key, they are two findings, each with its own `id`; the text at a terminal says at the second that it may be one secret. A random value of only letters in mixed case, with no digit, can read as a name and be let through in a few cases of a hundred; a named rule still finds the formats it knows. The folders of installed packages are passed over: a `node_modules` folder whose parent folder holds a `package.json` or an npm, pnpm, Yarn or Bun lockfile (any other `node_modules` is read), and what Composer installed in its `vendor-dir` (its `composer` and `bin` folders and the folder of each package of the lock). The package check, for its part, never reads a `node_modules` folder (see "What Cops reads beside the manifest, and when it says unresolved"). Each folder passed over is counted once (`installed` in the JSON), and the first ten, sorted, are named in a note and in `installed_folders` of the kind. In the git history a `node_modules` folder is passed over at a commit that has such a file beside it, and read at a commit that has none; the files Composer installed are read there, so a key in them is still reported from the history. A key someone committed inside a folder that is passed over is not looked for, as with the default rules of Gitleaks. A link out of the folder is not followed and fails the gate, except the interpreter of a virtual environment: a link in its `bin` folder named `python`, `python3`, `python3.N` or `pypy*`, or in its `Scripts` folder named `python*.exe`, where the environment is a folder below the one checked that holds a `pyvenv.cfg` with a `home` line. Those links are counted (`venv_links` in the JSON) and named in a note.
- **Secrets in the git history** are checked with `--history`: every version of every file that a branch, a remote branch, a tag, the stash or a worktree still reaches. A secret taken out of a file is still in the commits before, and anyone with a clone can read it. The answer names the first commit that held it. Cops reads the `.git` folder itself and does not run git, so nothing in the repository's settings runs. A part of the history that is not there, as in a shallow clone, fails the gate. So does a repository in a form Cops does not read: SHA-256 names, refs kept in another form or folder, grafts, a submodule checked by itself, a bare or separate git folder. Not seen: commits that only the reflog knows, the text of commits and tags, submodules, and where links point. Without `--history` the answer of a check says that the history was not checked.
- **GitLab CI** is read from `.gitlab-ci.yml` with the files of the repository it includes. Reported are a secret or all variables printed to the job log, a secret written in the file, `CI_DEBUG_TRACE`, the Docker socket, privileged containers, Docker in Docker, a download piped into a shell, images without a fixed version or digest, a deploy job that runs on any branch, and includes from a web address. Not seen, because they are not in the file: whether a runner is privileged, and whether a branch or a variable is protected. Not read: files of another project, components, files from a web address and files another job makes. Each of those has a finding, and a pipeline that holds nothing else fails the gate. So does an include of the repository that cannot be found. Templates of GitLab itself are not read and not mentioned.
- **Red** opens one connection to each of a short list of ports and asks one harmless question; a port that gives no clear answer may get a second connection with the same question over TLS. It tries no login, reads no stored data and changes nothing. It looks at the usual port of each service, so a console behind a web server on port 443 is not found. A MySQL server counts each look as a connection error, so do not repeat it many times in a row. Your own machine needs no permission. For any other host a person types its name at the terminal to say the test is allowed; an AI agent gets `NEEDS_PERSON`. That stops an agent that runs Cops as a program; it does not stop one that opens a terminal of its own and types the name.
- **Red, passively on the HTTPS service** (the `web` and `tls` kinds), opens a few ordinary connections to port 443 and reads what the server returns, changing nothing and sending no attack payload. The `tls` kind reports the certificate when it is expired, not yet valid, untrusted for the host or ending soon, and whether the server still accepts an obsolete TLS version (1.1 or older) or a weak cipher. Those two are asked with an offer each; one that gets no answer could not be judged, a note says which, and the gate does not fail for it. The `web` kind reports the response's missing or weak security headers (HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`) and a missing or weak content security policy. It reads only the response headers, never the body, and never follows a redirect. Every connection goes through the same permission and egress scope as the service scan, so a passive web check never reaches a host you did not allow. Active checks that prove a web weakness are a separate kind, run with `--mode active`: the first slice (reflected and DOM cross-site scripting, and a server misconfiguration) is built, behind a permission marked active that only a person may save; SQL injection and more cases are coming.
- **Red, attack-surface discovery** (the `domain` kind), with `cops red domain discover HOST`, maps what a domain exposes. It resolves the target, opens one connection to read the names in its TLS certificate, and for each discovered host inside the permitted scope opens one connection to see whether it answers. It discovers only from the certificate and from name resolution, never a brute-force word list that floods a resolver, and it is bounded: a capped number of names, a timeout on each, and a few at a time. It reaches no host outside the scope: a discovered host outside it is reported as found, not checked, and needs its own permission (`cops red grant add`) before Cops looks at it, so discovery never widens the permitted scope on its own. When the certificate of the host you named cannot be read, because the host is silent, cannot be reached or breaks off the TLS handshake, its names are missing and the gate fails. A port 443 that refuses the connection, or answers with something that is not TLS, has no HTTPS, which is a result, and a note says so; the `web` and `tls` kinds read it the same way. A discovered host that does not answer is a normal result too. Every connection goes through the same permission and egress scope as a red check. It keeps no asset list between runs yet, and the dashboard's map of the surface is separate.
- Exit code 0 means the gate passed, 9 that it failed. A pass can have findings: the first line at a terminal then says how many there are of each severity, and that they are below what fails the gate. A script reads `gate.passed` and `gate.failed_rules`, not the status of a kind: a kind can read `ok` and still be incomplete, which fails the gate with `kind-incomplete`. It fails on any secret, on a finding of severity high or critical, on a finding no one rated, on a vulnerability known to be exploited, on a check that failed, on a check that had to leave something out (a lockfile it cannot read, a host that does not answer, a text file that has a NUL byte, text in UTF-32, a link out of the folder), and on a kind the run asked for and skipped. A kind left out with `--skip` or by `--only` was not asked for and does not fail it; the answer names a built kind left out with `--skip` (`left_out` in the JSON). A kind that is coming soon could not have been checked, so it is named under "not checked (coming soon)" only. A vulnerability whose advisory gives no severity is shown as `unrated`, never as medium, and fails the gate under its own rule, `severity-unrated`; malware is always critical.
- **Counts.** The line of each kind ends with what was counted, and a note explains the counts that are easy to misread. `allowed` is how many values looked like a secret to a rule and were let through (see "Secrets" above); that rule does not report them, but another rule still may, as `generic-passphrase` does for a passphrase. `not_found` means the folder has no file of that kind, such as no Dockerfile for `iac`, so there was nothing to check. `cut` is how many answers of a website were longer than Cops reads of one, with nothing found in the part it read; the rest was not checked, a note says so, and the gate does not fail for it. `refused` is how many pages answered with HTTP 401, 403, 429 or any 5xx: a sign-in, a filter, a rate limit or a server error stood in place of the application, so what was found there, or not found, is about that page. A note says so. The gate does not fail for it, except when templates or active checks got nothing else and no such page answers what a template asked. `old_tls_unjudged` and `weak_cipher_unjudged` say that the host gave no answer to the offer of an obsolete TLS version or of a weak cipher. `requests` of a red check is how many connections were tried. For the `service` kind that is one for each port at every address of the host, up to 8 addresses, and one more over TLS where a port gave no clear answer; so `localhost`, which often has the two addresses `127.0.0.1` and `::1`, shows twice the number of `127.0.0.1`. A connection to an address outside the permission is counted too, but is not made. The note names the ports.
- Cops keeps the key for the fingerprints of found secrets, the saved red permissions and the advisory data in `~/.cops` (or the folder `COPS_HOME` names). The first blue check makes the key, `secret-id.key`, and says so once on stderr. The key gives a found secret the same `id` in every run, and without it nobody can guess a short password from its `id`. Each folder has its own key, so with another `COPS_HOME` the same secret gets another `id`. Keep the key private. "Uninstall" says what to delete.

## What Cops reads beside the manifest, and when it says unresolved

A package manager reads more than its lockfile or pom: settings files and folders of the repository change what it does. Cops reads them where it knows the rule. Where it cannot be sure what the package manager would do, the lockfile or the dependency is `unresolved`, which fails the gate. It never says "complete" by guessing: an unusual layout may give `unresolved` where nothing is wrong, and that is on purpose.

| Ecosystem | Read beside it | Unresolved when |
|---|---|---|
| npm | `.npmrc` in the lockfile's folder | `package-lock` or `shrinkwrap` is not `true` |
| pnpm | `pnpm-workspace.yaml` and `.npmrc` in the lockfile's folder and every folder above it | `lockfile` or `sharedWorkspaceLockfile` is not `true`, `gitBranchLockfile` is not `false`, or `lockfileDir` or `mergeGitBranchLockfilesBranchPattern` is set |
| Yarn | `.yarnrc.yml` and `.yarnrc` in the lockfile's folder and every folder above it | Yarn 3's `lockfileFilename` is not `yarn.lock`, or Yarn 1's `--install.no-lockfile` is not `false` |
| Composer | `composer.json` beside `composer.lock` | `"lock"` in `"config"` is not `true` |
| Cargo | `.cargo/config.toml` and `.cargo/config` in the folder of `Cargo.lock`, above it and below it; of `Cargo.toml` only the name of the package and `[workspace]` with its `members` and `exclude` (above) | `paths`, `include` or `resolver.lockfile-path` is set, or the file cannot be read. A replaced source, as `cargo vendor` writes it, changes nothing: Cargo takes it to hold the same crates |
| Maven | the `.mvn` folders of every folder `mvn` may start in (below) | a `.mvn` Cops cannot follow, or two that set a property the pom uses apart |
| pip | the files named by `-r` and `-c`, inside the folder | a requirement holds a `${VARIABLE}` |

For every settings file: a value other than the default, a setting written in a form Cops does not split, a key with a backslash (YAML and npm's `ini` read escapes in a quoted key, so it may spell any name), and a file Cops cannot read (a link, too large) make the lockfile unresolved. In YAML only a key at the top is a setting, so a package named `lockfile` under `catalog:` or `overrides:` changes nothing; a top level Cops cannot tell apart (braces, a merge key `<<`, a document marker, a tab in an indent, an indent that goes back) makes every line count. Yarn's `yarnPath` (`yarn-path` in `.yarnrc`) is not counted: every Yarn reads `yarn.lock` unless a setting above says otherwise, and Cops reads those settings whatever the Yarn version.

Installed packages are not read, as their lockfile gives them. `node_modules` is passed over; one with no lockfile beside or above it is unsupported. In the `vendor-dir` that Composer has filled (it holds `composer/installed.json`), only `composer/`, `bin/` and the folder of each package the lock names are passed over; anything else in it is read. A `vendor-dir` that is not below the folder of `composer.json` passes nothing over. Three more sorts of copies are passed over, with every lockfile and manifest in them, counted as `installed` of the package check and named in a note, the first ten, environments first: a crate that `cargo vendor` wrote (a `.cargo-checksum.json` beside its `Cargo.toml`), when a `Cargo.lock` in a folder above it gives it, at that version, with a source, as Cargo never uses the lock a crate ships; a module that `go mod vendor` wrote, when `vendor/modules.txt` names it and so does the `go.mod` or `go.sum` beside `vendor`; and the packages in a Python virtual environment (a folder with a `pyvenv.cfg` that names its home), which are checked only as far as a requirements file of the project pins them: `site-packages` below `lib`, `lib64` or `Lib`, and `share/jupyter`. The rest of the environment's folder is read, as it may be a folder of the project. A requirements file counts for an environment when it is in the environment's folder or above it, or anywhere below the folder that holds the environment, but not further down in the environment's own folder, inside another environment or inside an installed package. The note names the first file that counted; Cops does not compare the environment with it. An environment without one is counted once as `unsupported`, which fails the gate; `pip freeze > requirements.txt` in that environment writes one (in Windows PowerShell `pip freeze | Out-File -Encoding ascii requirements.txt`, as its `>` writes UTF-16, which is not read). Any other copy is read like the rest of the folder: a vendored crate that no lock above it gives, and a `Cargo.lock` in `target`.

Maven, where `mvn` may start, and what each start reads:

- **Starts.** The pom's own folder, each folder above it that has a `pom.xml`, the folder of each parent, and the folder of every pom that builds the pom as a module, in any profile and through other poms that build that one. A pom whose modules Cops cannot place (a `${property}`, a path out of the folder, a file not named `pom.xml`, a path through a link, a pom it cannot read) may build any pom, so its folder is a start of every pom.
- **`.mvn`.** Each start reads the nearest `.mvn` at or above it. A `.mvn` that is a file (the `mvn` script passes it, `mvn.cmd` stops at it) or a link out of the folder leaves no property known.
- **`.mvn/maven.config`.** A `-D` wins over the pom; `-Dname=` sets the empty string. A settings file, another pom, an option Cops does not know, a goal, a quote or a file that is not UTF-8 leaves no property known; a line that Maven 3.8 and 3.9 read apart leaves that property unknown.
- **`.mvn/jvm.config`** leaves `${version}` and the other fields named with no prefix unknown, unless a `-D` or a pom sets them. **`.mvn/extensions.xml`** makes the pom unresolved.
- **`.mvn/wrapper/maven-wrapper.properties`**, in any folder at or above a start: its `distributionUrl` must name Apache Maven 3.8 or 3.9 by its coordinates (any host). Another Maven, another file, a `.mvn` Cops cannot look into (a link out of the folder) or a line Cops cannot read leaves no property known.
- **Not in the folder:** a `-D` on the command line, `MAVEN_OPTS`, `MAVEN_ARGS`, the `settings.xml` of the machine and the Maven installed on it. A pom under `node_modules` or in a package folder Composer fills is not seen.

## Advisory data

`cops update --data` fetches eight public files into `~/.cops/data`: about 300 MB on 2026-12-19 for seven of them (npm 225 MB, PyPI 39 MB, Go 13 MB, Packagist 12 MB, Maven 11 MB, the exploit scores 3 MB, the exploited list 2 MB), and the crates.io file, which is not measured yet. It asks for whole files at fixed addresses, so nobody learns which packages you have. Run it again whenever you want newer data: new malware is reported every hour. A check names the day the data was fetched, and says so when it is a week old or more; it never fetches by itself.

| Data | From | Licence |
|---|---|---|
| Advisories for Go, npm, Maven, PyPI, Packagist and crates.io, with reported malware | [OSV](https://osv.dev) | by source, mostly CC-BY 4.0 and CC0 |
| Vulnerabilities known to be exploited | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 |
| Exploit scores | [EPSS, FIRST](https://www.first.org/epss/) | free to use, with attribution |

A new file is used only when it arrived whole, can be read, has advisories of which at least half name the package manager the file is for, and has of every kind at least half the entries of the one before. Otherwise the old one stays, and the command says so. A check refuses a fetched file where fewer than half name it, too, and says that it is damaged. On a machine without network, copy the `data` folder from another one, or give a folder of OSV files with `--advisories`; that folder then takes the place of all eight. Cops cannot know whether such a folder is complete.

## Commands

`cops --help`, or `cops help`, lists the commands that work with a line on each, the kinds that `--only` and `--skip` take, and what each safety tier means. `cops help blue check` shows the same as `cops blue check --help`.

| Group | Names |
|---|---|
| Teams | `blue` `red` |
| Built-in | `update` `version` `schema` |

The command table holds more commands, coming soon. Each answers `COMING_SOON` (exit 1), and help and `cops schema` leave it out; `cops schema --coming-soon` lists them all, and the [roadmap](docs/plan.md#commands-coming-soon) names them. Plain synonyms: `scan` for `check`, `ls` for `list`, `rm` for `remove`, and `cops help` for `cops --help`.

A red check reaches a target only inside a permission. This machine is always allowed. For any other host, a person first saves a scoped permission with `cops red grant add HOST`: `--until DATE` with `--ref` records a written authorisation that ends on that date, no `--until` marks a target you own, and `--scope` is the addresses and CIDRs a check may reach (the target's own addresses by default). After that, `cops red check HOST` runs without asking, inside the saved scope; the egress scope is enforced in the binary, so a check never reaches a host outside it. `cops red grant list` shows the permissions and their level, and `cops red grant remove HOST` deletes one. Saving and removing a permission asks at the terminal, the same as a one-off check: Cops confirms the host with you first, and an AI agent that runs Cops as a program gets `NEEDS_PERSON`. That stops an agent that has no terminal; it does not yet stop one that opens a terminal of its own and answers. A stronger, OS-level person check is coming. With no saved permission, a person may still allow one run by confirming it at the terminal.

By default a red check only reads. `cops red check HOST --mode active` runs the proof-only active web checks: it proves common web weaknesses (reflected and DOM cross-site scripting, and a server misconfiguration) on a site you own or are authorised to test, and stops there. It reads no data out, opens no shell, and uses no method that writes or changes state. Active proof is opt-in: it runs only when the saved permission is marked active, which a person sets at the terminal with `cops red grant add HOST --active`; under it an agent may run the check too. With a passive permission or none, the check refuses before any request. Every request stays inside the saved scope and a shared rate budget; `--rate` lowers the requests a second of the active checks, or of the templates in a check with `--templates`; the ceiling is fixed and nobody can raise it. A check with neither refuses `--rate`.

## What v1.0.0 keeps stable

From v1.0.0 on, what this table names changes only by adding: a new command, flag, field or name may come in any release, and a rename or a removal waits for 2.0.0.

| Part | What stays |
|---|---|
| Commands | `cops blue check [FOLDER]` with `--only`, `--skip`, `--history`, `--timeout` and `--advisories`; `cops red check HOST` with `--only`, `--skip`, `--timeout`, `--mode`, `--rate` and `--templates`; `cops red domain discover HOST` with `--only`, `--skip` and `--timeout`, which maps a domain's attack surface; `cops red grant add HOST` with `--until`, `--ref`, `--scope` and `--active`, `cops red grant list`, and `cops red grant remove HOST`, the saved scoped permissions a red check and discovery read; `cops update --data` with `--timeout`; `cops version`; `cops schema` with `--coming-soon`; `--help`, `-h` and `--version`; `cops help`, alone or with a command after it, which shows the same as `--help`; the synonyms `scan` for `check`, `ls` for `list` and `rm` for `remove`, so `cops blue scan` runs `cops blue check` |
| The answer for a program | One JSON object on stdout when stdout is not a terminal, or when `COPS_AGENT=1` is set: `ok`, `command`, `data` or `error` (`code`, `message`, `hint`), and `meta` (`contract`, `version`, `duration_ms`) |
| The data of a check | The fields with their types are listed in [`check-blue.golden`](internal/cli/testdata/check-blue.golden) and [`check-red.golden`](internal/cli/testdata/check-red.golden). A test holds each team's answer to its list. `cve`, `cwe`, `epss`, `first_seen`, `last_seen` and `owasp` of a finding are left out when they are not known; no `epss` means not known, or 0. An engine in `engines[]` of a kind has `stopped`, the limit it stopped at, only when it did not finish its checks. A place in `locations[]` has `file`, `line`, `commit`, `package`, `version` and `url`, each left out where it does not apply |
| The data of `cops schema` | `commands[]`, each with `command`, `scope`, `area`, `verb`, `tier` and `built`; `scope` and `area` are left out for a command that has none. The tiers are `read`, `change`, `protected`, `dangerous`, `safety` and `person` |
| The data of `cops version` | `version` and `commit`: the tag and the commit a release was built from. A build from source without them has version `dev` and an empty commit |
| The data of `cops update --data` | `files[]`, each with `name`, `source` and `entries`. When a file is not updated, the answer is the error `DATA` in place of data, and its message says why |
| Exit codes | 0 passed, 1 error (`COMING_SOON` too), 2 usage, 3 not found, 6 needs a person, 9 the gate failed. 7 (time out) and 8 (conflict) keep these meanings and are not returned yet |
| Names in the answer | the kinds that `--only` and `--skip` take; the gate rules `kind-failed`, `kind-incomplete`, `kind-skipped`, `secret-found`, `severity-high`, `severity-unrated` and `known-exploited`; the count names of a kind; the statuses of a kind and of an engine `ok`, `failed` and `skipped`; the severity of a finding `critical`, `high`, `medium`, `low`, `info` and `unrated`; its confidence `high`, `medium` and `low`; its status `new`, `known`, `waived` and `fixed`; the error codes `USAGE`, `NOT_FOUND`, `COMING_SOON`, `NEEDS_PERSON`, `POLICY`, `HISTORY`, `HOME`, `DATA` and `INTERNAL` |
| Files | the Cops folder `~/.cops` (or the folder `COPS_HOME` names), the advisory data that `cops update --data` writes in it, and the saved red permissions in `grants.json`, a file only its owner can read |

Experimental, and may change in any release:

- every command that answers `COMING_SOON`;
- the names of the engines, in `engines[]` of a kind and of a finding: an engine may be renamed, split or replaced;
- text for people: the text answer at a terminal, help, and in the JSON the `message` and `hint` of an error, the `notes`, the `reason` of a kind, and the `title` and `fix` of a finding. A program reads the codes and names above, not these texts;
- the values of the fields of a finding that no check fills yet: `reachable` (`unknown`, or `yes` for a red finding), and `first_seen` and `last_seen`, which are left out until a check fills them;
- the statuses `known`, `waived` and `fixed` of a finding: a check does not return them yet, every finding it gives is `new`. The names stay; what sets them comes later.

## Three layers

| Layer | State | What it is |
|---|---|---|
| Tools | works today | Cops's own engines for both teams behind one front |
| Agent | works today; an MCP server is coming soon | guarded commands an AI agent can run. An agent can check and read fixes. It can never waive a finding or loosen the gate |
| AI | coming soon | optional, with your own key, off by default: sort findings, explain them, write a patch, write the summary |

## Rules it keeps

- It tests only what you own or may test in writing. A step that touches a target needs permission for that target.
- A found secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Nothing leaves your machine unless you turn the AI on (coming soon), and then only what you allow.

## License

Cops is free and open source under the
[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0). You can use it
for any purpose, at home or at work. If you change Cops and give it to
others, or let them use it over a network, you must share the source code
of your version under the same license.

Want to build Cops into a closed-source product, or does your company
not allow AGPL software? A [commercial license](COMMERCIAL_LICENSE.md) is
available. Contributors sign a short
[Contributor License Agreement](CLA.md) once.

© Sugeng Agung Suganda
