# Security Policy

## Reporting a vulnerability

Please report vulnerabilities privately through
[GitHub security advisories](https://github.com/wal8y/symbiote/security/advisories/new).
Do not open a public issue for an unfixed security bug.

Include:

- the Symbiote version or commit
- how you run it (proxy, event ingest, MCP)
- a minimal request or set of steps that shows the problem
- the impact you expect

Do not include live credentials, customer data, or data from systems you do
not own.

You should receive an acknowledgement within a few days. Once a fix is ready we
will publish an advisory and credit you unless you prefer otherwise.

## Supported versions

Security fixes are made on `main` and included in the next release.

## Operating Symbiote safely

Symbiote handles security-sensitive traffic. Treat these as secrets:

- `JWT_SECRET` and `data/.jwt-secret`
- `data/.master-key`, which encrypts stored AI provider keys
- `SYMBIOTE_INGEST_KEY`, `SYMBIOTE_CORE_TOKEN`, and MCP tokens
- the SQLite databases under `data/`

Set `SYMBIOTE_ENV=production` in production, put the console behind TLS, and
enable `trust_proxy` only behind a load balancer you control.
