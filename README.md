# cops

One local command line for DevSecOps, for people and AI agents.

> **Status: design stage.** There is no code and no release yet. The planned work is in the [issues](https://github.com/sgnd/cops/issues). This repository was named `oops` until 2026-12-14.

## What it will do

cops is one scanner written from scratch. It does not wrap or run other scanners. It reads the rule formats and data that security teams already use, so existing rules keep working. You get one list of findings, one report and one pass or fail, on your own machine, with no account and no upload.

| Area | Finds | Formats and data it is planned to read |
|---|---|---|
| Code and secrets | leaked credentials, insecure code, vulnerable or malicious packages | Gitleaks rule files, Semgrep rule syntax, OSV advisories |
| Infrastructure | CVEs in servers, images and clusters, weak server settings, open ports, misconfiguration | OSV and distribution advisories, Rego checks, Nuclei templates |
| Web applications | XSS, SQL injection, SSRF and other web weaknesses, TLS problems | Nuclei templates, OpenAPI descriptions |
| Attack surface | subdomains, live hosts, open ports and endpoints of your domain | certificate transparency and public sources |

Results go out in the formats other tools read: SARIF, CycloneDX, SPDX and VEX. Which rule sets and data cops may ship is decided by their licences and is still being read.

## Three layers

| Layer | What it is |
|---|---|
| Tools | cops's own engines for the four areas behind one front |
| Agent | guarded commands an AI agent can run. An agent can check and read fixes. It can never waive a finding or loosen the gate |
| AI | optional, with your own key, off by default: sort findings, explain them, write a patch, write the summary |

## Rules it keeps

- It tests only what you own or may test in writing. A step that touches a target needs permission for that target.
- A found secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Nothing leaves your machine unless you turn the AI on, and then only what you allow.

## Licence

Planned: AGPL-3.0, with a commercial licence on request. The licence file comes with the first code.
