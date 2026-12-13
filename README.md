# cops

One local command line for DevSecOps, for people and AI agents.

> **Status: design stage.** There is no code and no release yet. The planned work is in the [issues](https://github.com/sgnd/cops/issues). This repository was named `oops` until 2026-12-14.

## What it will do

cops drives existing open-source security scanners behind one command. You get one list of findings, one report and one pass or fail, on your own machine, with no account and no upload.

| Area | Finds | Engines it drives |
|---|---|---|
| Code and secrets | leaked credentials, insecure code, vulnerable or malicious packages | Gitleaks, TruffleHog, Semgrep, osv-scanner |
| Infrastructure | CVEs in servers, images and clusters, weak server settings, open ports, misconfiguration | Trivy, Nuclei, Lynis |
| Web applications | XSS, SQL injection, SSRF and other web weaknesses, TLS problems | OWASP ZAP, Nuclei, Dalfox |
| Attack surface | subdomains, live hosts, open ports and endpoints of your domain | Subfinder, httpx, Naabu, Katana |

## Three layers

| Layer | What it is |
|---|---|
| Tools | the scanners of the four areas behind one front |
| Agent | guarded commands an AI agent can run. An agent can check and read fixes. It can never waive a finding or loosen the gate |
| AI | optional, with your own key, off by default: sort findings, explain them, write a patch, write the summary |

## Rules it keeps

- It tests only what you own or may test in writing. A step that touches a target needs permission for that target.
- A found secret's value is never printed, stored or sent.
- A scanner that failed is reported as failed, never as clean.
- Nothing leaves your machine unless you turn the AI on, and then only what you allow.

## Licence

Planned: AGPL-3.0, with a commercial licence on request. The licence file comes with the first code.
