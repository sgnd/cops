# cops

One local command line for DevSecOps, for people and AI agents.

> **Status: design stage.** There is no release yet, and no check is built. The planned work is in the [issues](https://github.com/sgnd/cops/issues). This repository was named `oops` until 2026-12-14.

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

## Commands

The command table is in place. Only `cops version` and `cops schema` run today. Every other command answers `NOT_BUILT` (exit 1) until its work lands. `cops schema` lists every command with its safety tier.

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
