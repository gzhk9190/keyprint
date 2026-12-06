# Security Policy

## The premise

keyprint's entire value is that you can paste a live secret into it. Everything
in this project is subordinate to one rule: **the tool never transmits a secret
anywhere except provider endpoints you explicitly authorize, and never at all
by default.**

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x | ✅ |

## Reporting a vulnerability

Open a [security advisory](https://github.com/gzhk9190/keyprint/security/advisories/new)
(do not open a public issue). Include a minimal reproduction and the affected
command. Especially valuable: any path by which a secret could reach the
network without an explicit user authorization, any path by which a full secret
could be written to disk or a log, and any way the ownership gate could be
bypassed.

You will get a response within 7 days. Fixes ship as patch releases.

## Scope notes

- Verification calls (`keyprint verify`, `keyprint fingerprint --allow-network`)
  are *by design* networked, gated behind `--authorized-owner`, declared before
  execution, and audit-logged locally. Reports about their existence are not
  vulnerabilities; reports about bypassing their gates are.
- The local audit log (`~/.keyprint/audit.jsonl`) is written secret-free by
  design; a bug that puts a secret in it is in scope.
