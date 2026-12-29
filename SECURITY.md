# Security policy

## Report a vulnerability

Do not open a public issue for a vulnerability.

Use GitHub's private reporting: the **Security** tab of this repository, then **Report a vulnerability**.

Include the version, the command you ran, what you expected and what happened. A proof of concept helps.

## What to expect

| Step | Target |
|---|---|
| Acknowledge your report | 3 working days |
| First assessment | 10 working days |
| Fix and advisory | agreed with you, by severity |

You will be credited in the advisory unless you ask not to be.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | yes |
| the newest release candidate (until v1.0.0) | yes |
| an older release candidate | no |

Until v1.0.0 is released, the newest release candidate is the only download,
and a security fix lands in the next release candidate. Once v1.0.0 is out,
fixes land in the next release on the 1.0.x line, and older candidates are no
longer supported. There is no separate branch for older versions.

## Scope

In scope: the `cops` command line in this repository, including its release files and CI workflows.

Out of scope: findings that need access to a machine you already control, and scanning of systems you do not own.
