# cops

One local command line for DevSecOps, for people and AI agents.

> **Status: early.** There is no release yet. The first check of each team runs: build it with `make build` and see "What works today". The planned work is in the [issues](https://github.com/sgnd/cops/issues). This repository was named `oops` until 2026-12-14.

## What it will do

cops is one scanner written from scratch. It does not wrap or run other scanners. It reads the rule formats and data that security teams already use, so existing rules keep working. You get one list of findings, one report and one pass or fail, on your own machine, with no account and no upload.

## Two teams

Every check belongs to one of two teams. The team is the first word of the command.

| | Blue team | Red team |
|---|---|---|
| Looks | from the inside, at what you have | from the outside, at a running target, as an attacker would |
| Touches someone's system | no: it reads files and settings | yes: it sends requests, so it needs permission for that target |
| Who may start it | you or your AI agent | you. An agent may only check a target you gave permission for |

| Team | Area | Finds | Formats and data it is planned to read |
|---|---|---|---|
| Blue | Code and secrets | leaked credentials, insecure code, vulnerable or malicious packages | Gitleaks rule files, Semgrep rule syntax, OSV advisories |
| Blue | Infrastructure, from the inside | CVEs in servers, images and clusters, weak server settings, misconfiguration | OSV and distribution advisories, Rego checks |
| Red | Web applications | XSS, SQL injection, SSRF and other web weaknesses, TLS problems | Nuclei templates, OpenAPI descriptions |
| Red | Attack surface | subdomains, live hosts, open ports, exposed services and endpoints of your domain | certificate transparency and public sources, Nuclei templates |

Both teams share one list of findings, one policy and one report.

Results go out in the formats other tools read: SARIF, CycloneDX, SPDX and VEX. Which rule sets and data cops may ship is decided by their licences and is still being read.

## What works today

| Command | What it checks |
|---|---|
| `cops blue check` | the current folder, or the one you name: leaked secrets, Go, npm, Maven, Python and Composer packages with known vulnerabilities, Dockerfiles, GitHub Actions workflows, GitLab CI files |
| `cops update --data` | nothing: it fetches the public data that packages are looked up in |
| `cops red check HOST` | services of that host that others can reach. Shown to answer without a login: Docker, Redis, the Kong admin API, Prometheus, Kafka, Elasticsearch, MongoDB, the kubelet. Shown to be reachable only, login not tested: etcd, MySQL, PostgreSQL, RabbitMQ, Grafana, Argo CD, Keycloak, Portainer, SonarQube, MinIO |

Both checks take `--only`, `--skip` and `--timeout`. The answer ends with what was not checked.

- **Blue** makes no network call. It looks packages up in advisory data on your machine; without that data the kind is skipped, and the answer says so (see "Advisory data"). A kind you name with `--only` may not be skipped: the gate then fails.
- **Packages** are read from `go.mod`, `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`, `yarn.lock`, `composer.lock`, the requirements files of pip (`requirements*.txt`, with the files they name by `-r` and `-c` inside the folder) and `pom.xml`. A package that is malware is critical, stands at the top, and its fix says to replace the secrets of every machine that installed it. A vulnerability says whether it is known to be exploited (CISA) and how likely that is (EPSS). Maven has no lockfile, so `pom.xml` gives the dependencies it declares, with their versions from its properties, from parent poms inside the folder and from the `-D` of `.mvn/maven.config`, which wins over the pom as it does in Maven; a dependency of a dependency is not known. A `-D` on the command line or in `MAVEN_OPTS`, and the `settings.xml` of the machine, are not in the folder; a `maven.config` that names a settings file or another pom, and a `.mvn/extensions.xml`, leave the pom unresolved. Which profiles of a pom are active is decided where it is built, so the version each profile gives is reported as well. A requirement of pip counts when it pins a version with `==`; the file is read with pip's own rules for lines, comments and options, and a requirement that holds a `${VARIABLE}` is unresolved. A dependency with no version cops can tell (a range, `LATEST`, an unpinned requirement, a branch, a version a parent or BOM outside the folder manages) is shown as `unresolved`, is not checked, and fails the gate, so it never looks safe. A lockfile that a setting of the folder makes its package manager pass over (`package-lock=false` in `.npmrc`, `lockfile: false` of pnpm, `lockfileFilename` of Yarn 3, `"lock": false` in `composer.json`) is unresolved. Installed packages are not read, as their lockfile gives them: `node_modules`, and the folder Composer fills (its `vendor-dir`); a `node_modules` with no lockfile beside or above it is unsupported. Other lockfiles and manifests, such as those of Bun, Poetry, uv, Pipenv, Gradle, Cargo and Bundler, are not read yet and fail the gate. So does a lockfile in another form than its package manager writes: the readers are meant to refuse it. Malware that nobody has reported yet is not found.
- **Secrets in the git history** are checked with `--history`: every version of every file that a branch, a remote branch, a tag, the stash or a worktree still reaches. A secret taken out of a file is still in the commits before, and anyone with a clone can read it. The answer names the first commit that held it. cops reads the `.git` folder itself and does not run git, so nothing in the repository's settings runs. A part of the history that is not there, as in a shallow clone, fails the gate. So does a repository in a form cops does not read: SHA-256 names, refs kept in another form or folder, grafts, a submodule checked by itself, a bare or separate git folder. Not seen: commits that only the reflog knows, the text of commits and tags, submodules, and where links point. Without `--history` the answer of a check says that the history was not checked.
- **GitLab CI** is read from `.gitlab-ci.yml` with the files of the repository it includes. Reported are a secret or all variables printed to the job log, a secret written in the file, `CI_DEBUG_TRACE`, the Docker socket, privileged containers, Docker in Docker, a download piped into a shell, images without a fixed version or digest, a deploy job that runs on any branch, and includes from a web address. Not seen, because they are not in the file: whether a runner is privileged, and whether a branch or a variable is protected. Not read: files of another project, components, files from a web address and files another job makes. Each of those has a finding, and a pipeline that holds nothing else fails the gate. So does an include of the repository that cannot be found. Templates of GitLab itself are not read and not mentioned.
- **Red** opens one connection to each of a short list of ports and asks one harmless question; a port that gives no clear answer may get a second connection with the same question over TLS. It tries no login, reads no stored data and changes nothing. It looks at the usual port of each service, so a console behind a web server on port 443 is not found. A MySQL server counts each look as a connection error, so do not repeat it many times in a row. Your own machine needs no permission. For any other host a person types its name at the terminal to say the test is allowed; an AI agent gets `NEEDS_PERSON`. That stops an agent that runs cops as a program; it does not stop one that opens a terminal of its own and types the name.
- Exit code 0 means the gate passed, 9 that it failed. It fails on any secret, on a finding of severity high or critical, on a vulnerability known to be exploited, on a check that failed, and on a check that had to leave something out, such as a lockfile it cannot read or a host that does not answer. A vulnerability without a severity, unless it is malware, counts as medium and does not fail the gate yet.
- cops keeps the key for the fingerprints of found secrets and the advisory data in `~/.cops` (or the folder `COPS_HOME` names).

## Advisory data

`cops update --data` fetches seven public files, about 300 MB on 2026-12-19 (npm 225 MB, PyPI 39 MB, Go 13 MB, Packagist 12 MB, Maven 11 MB, the exploit scores 3 MB, the exploited list 2 MB), into `~/.cops/data`. It asks for whole files at fixed addresses, so nobody learns which packages you have. Run it again whenever you want newer data: new malware is reported every hour. A check names the day the data was fetched, and says so when it is a week old or more; it never fetches by itself.

| Data | From | Licence |
|---|---|---|
| Advisories for Go, npm, Maven, PyPI and Packagist, with reported malware | [OSV](https://osv.dev) | by source, mostly CC-BY 4.0 and CC0 |
| Vulnerabilities known to be exploited | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) | CC0 |
| Exploit scores | [EPSS, FIRST](https://www.first.org/epss/) | free to use, with attribution |

A new file is used only when it arrived whole, can be read, and of every kind at least half the entries of the one before. Otherwise the old one stays, and the command says so. On a machine without network, copy the `data` folder from another one, or give a folder of OSV files with `--advisories`; that folder then takes the place of all seven. cops cannot know whether such a folder is complete.

## Commands

The command table is in place. `cops version`, `cops schema`, `cops update --data` and the two checks above run today. Every other command answers `NOT_BUILT` (exit 1) until its work lands. `cops schema` lists every command with its safety tier.

| Group | Names |
|---|---|
| Teams | `blue` `red` |
| Built-in | `list` `test` `config` `update` `version` `schema` |
| cops's own | `credential` `group` `policy` `engine` `finding` `waiver` `report` |
| Across teams | `export` `import` `status` |
| About cops | `agent` `audit` `doctor` |

Ask any level for its next words with `--help`, for example `cops blue --help`. The blue team has the types project, image, cloud and cluster; the red team has site. Plain synonyms: `scan` for `check`, `ls` for `list`, `rm` for `remove`.

## Three layers

| Layer | What it is |
|---|---|
| Tools | cops's own engines for both teams behind one front |
| Agent | guarded commands an AI agent can run. An agent can check and read fixes. It can never waive a finding or loosen the gate |
| AI | optional, with your own key, off by default: sort findings, explain them, write a patch, write the summary |

## Rules it keeps

- It tests only what you own or may test in writing. A step that touches a target needs permission for that target.
- A found secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Nothing leaves your machine unless you turn the AI on, and then only what you allow.

## Licence

AGPL-3.0 (see `LICENSE`), with a commercial licence on request (see `COMMERCIAL-LICENSE.md`).
