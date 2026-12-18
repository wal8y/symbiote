<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="public/assets/logo-on-dark.png">
  <img src="public/assets/logo-on-light.png" alt="Symbiote" width="104">
</picture>

# Symbiote

**A self-hosted security layer that attaches to any HTTP backend.**

Reverse proxy with request inspection, IP intelligence and origin blocking,
database hardening and index tuning, commit-triggered vulnerability scans, AI-assisted investigations, and a
permissioned MCP server so agents can operate it.

[![test](https://github.com/wal8y/symbiote/actions/workflows/test.yml/badge.svg)](https://github.com/wal8y/symbiote/actions/workflows/test.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-a855f7.svg)](LICENSE)
![Rust](https://img.shields.io/badge/core-Rust-7e22ce.svg)
![Node](https://img.shields.io/badge/console-Node%2020%2B-7e22ce.svg)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-7e22ce.svg)

</div>

<p align="center">
  <img src="docs/images/global-traffic.png" alt="Global Traffic: request origins on a 3D globe with origin policy controls" width="900">
</p>

---

## Install

One command installs Symbiote into `~/.symbiote` and opens the setup wizard.

**Linux and macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/wal8y/symbiote/main/install.sh | sh
```

**Windows (PowerShell)**

```powershell
irm https://raw.githubusercontent.com/wal8y/symbiote/main/install.ps1 | iex
```

The installer needs git and Node.js 20 or newer. It downloads the prebuilt core
for your system from the latest release and checks it against the published
`.sha256`, or builds it with `cargo` when no prebuilt binary exists. Set
`SYMBIOTE_WINDOW=1` to open the wizard in a new themed terminal window, or
`SYMBIOTE_NO_SETUP=1` to install without starting it.

The wizard (`symbiote setup`) asks what you are protecting, finds the listening
services and containers on the machine, connects an AI provider or prints the MCP
configuration for Claude Code, Claude Desktop or Cursor, creates the
administrator, and then injects Symbiote in front of the backend. At the end it
prints a one-time link, `http://<host>:<console-port>/symbioticdashboard?key=...`,
that signs you in once and expires after 15 minutes. `symbiote key` prints a new
one.

### What the installer changes

| Change | Where | Undo |
| --- | --- | --- |
| Program files, the core binary, data and logs | `~/.symbiote` (`%USERPROFILE%\.symbiote` on Windows) | delete the folder |
| The `symbiote` command | `~/.local/bin/symbiote` (`~/.symbiote/cmd` on your user PATH on Windows) | delete the file |
| Setup state, tokens and the undo record (mode 0600) | `~/.config/symbiote`, `~/Library/Application Support/Symbiote`, or `%APPDATA%\Symbiote` | delete the folder |
| Port takeover, only after you confirm | Linux: an nftables table `inet symbiote` (or iptables `REDIRECT` rules) sending outside traffic on the backend port to the proxy. macOS: the pf anchor `com.apple/250.SymbioteTakeover`. Windows: you move the backend to a private port and the proxy takes the public one. | `symbiote uninject` |
| Docker port binding, only after you confirm | The `ports:` line in the backend's compose file is changed to `127.0.0.1:<port>:<port>`, with a backup | `symbiote uninject` |
| Start at boot, only after you confirm | systemd user unit, launchd agent, or a scheduled task | `symbiote uninject --all` |

Every command that needs root or administrator rights is shown before it runs,
and nothing privileged runs without a yes. `symbiote uninject --dry-run` lists
what would be undone, and `symbiote status` shows what is running and what was
changed.

## Contents

- [Install](#install)
- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Quick start](#quick-start)
- [Protecting a backend](#protecting-a-backend)
- [IP intelligence and origin policy](#ip-intelligence-and-origin-policy)
- [Request inspection](#request-inspection)
- [Active defense](#active-defense)
- [Database security](#database-security)
- [Infrastructure monitoring](#infrastructure-monitoring)
- [MCP server](#mcp-server)
- [AI providers, agents and limits](#ai-providers-agents-and-limits)
- [Permissions](#permissions)
- [Configuration](#configuration)
- [HTTP API](#http-api)
- [Development](#development)
- [Security](#security)
- [Contributing](#contributing)
- [License and attribution](#license-and-attribution)

## Overview

Symbiote sits in front of a backend written in any language. Every request
passes through a Rust proxy that rate-limits it, checks where it comes from,
and inspects it for injection before it reaches your service. Blocks,
failures, and suspicious traffic are recorded and raised as alerts.

It also watches the git repositories behind your services. A new commit raises
an alert; a scan then lists the routes the diff introduced and matches your
lockfiles against the [OSV](https://osv.dev) vulnerability database, proposing
the version bump that fixes each finding.

Everything an operator can do in the web console is also exposed as an MCP
tool, gated by the same per-user capabilities, so an agent such as Claude Code
or Cursor can attach services, review alerts, and run investigations.

## Features

| Area | What it does |
| --- | --- |
| **Request protection** | Body size cap, per-IP rate limiting, and about 25 attack rules (SQL and NoSQL injection, XSS, command injection, path traversal and file reads, SSRF, Log4Shell, template injection, XXE, web shells, scanners, and more) applied to every part of the request, plus prompt-injection detection on AI routes. Security headers on every response (CSP, `nosniff`, frame denial, HSTS in production). |
| **Request inspection** | Every proxied request is broken into its path, query parameters, headers, cookies, and body fields (JSON, forms, multipart uploads, XML). The Request Inspector shows which rule matched in which part, highlights the payload, and lets an analyst pivot by IP or rule, copy the request as curl, or block the source. Secrets are redacted before storage. |
| **OWASP Core Rule Set** | The official CRS release (pinned version, SHA-256 verified) is compiled into the proxy's request inspection, adding over a hundred community-maintained rules on top of Symbiote's own. |
| **Honeypots** | Decoy paths (`/.env`, `/.git/config`, WordPress and phpMyAdmin logins, SQL dumps, cloud credential endpoints) return convincing fakes laced with a bait credential. Whoever touches a trap, or later uses the bait anywhere, is denied at the proxy. |
| **CrowdSec** | Symbiote works as a CrowdSec bouncer: bans from your CrowdSec agent and its community blocklist are enforced at the proxy. |
| **Secret and self scanning** | Gitleaks checks every new commit in watched repositories for committed secrets; Nuclei scans your own backend for known weaknesses on a schedule. |
| **IP intelligence** | City-level geolocation and ASN from DB-IP Lite. Detects datacenter and cloud addresses (AWS, Google Cloud, Azure, Cloudflare, Oracle, DigitalOcean, Linode, Hetzner, OVH, and others), Tor exit nodes, and Spamhaus DROP networks. Data refreshes automatically. |
| **Origin policy** | Block datacenter, Tor, or DROP-listed traffic globally or per service, deny individual IPs and CIDRs, and allowlist addresses that always pass. |
| **Database security** | Connects to PostgreSQL and MySQL/MariaDB, audits security settings, privileges, and server versions, recommends indexes from real query statistics, applies approved fixes with rollback, and detects (optionally kills) sessions running SQL injection payloads. |
| **Infrastructure monitoring** | A live, btop-style view of the host Symbiote runs on and of any VPS you connect: CPU per core, memory, disks, network, temperatures, processes and listening ports. Host threat detection raises alerts for SSH brute force and logins after failures, new listening ports, cryptominers, binaries running from temp dirs or deleted from disk, runaway CPU, changes to accounts, sudoers, SSH keys, cron and systemd units, full disks and memory pressure. |
| **Remote nodes** | `symbiote node` on each VPS pushes its metrics and detections to a central Symbiote over HTTPS with a per-node token (stored hashed, revocable). |
| **Monitoring** | Endpoint inventory, blocked and failed requests, upstream health checks that raise and clear alerts on their own. |
| **Commit scanning** | Alerts on every new commit in a watched repository, flags new routes, and checks lockfiles against OSV. |
| **Patch proposals** | Each finding becomes a proposal that bumps only the affected lockfile pin. Applying it requires the `approve_patch` capability; per-service auto-apply is off by default. |
| **AI** | Investigations of individual events and a console assistant, using OpenAI, Anthropic, DeepSeek, Gemini, xAI, Ollama, or any OpenAI-compatible endpoint, or a coding agent you are already signed in to (Claude Code, Codex CLI, Gemini CLI) running inside Symbiote with only Symbiote's MCP tools. A connected MCP client can lend its own model through sampling. Every provider has token budgets, rate limits, a model allowlist and a cost cap, with usage tracked per provider and per user. API keys are encrypted at rest. |
| **MCP** | 32 tools over stdio, authenticated with per-user bearer tokens. |
| **Command Center** | A live SOC overview that streams from the core every few seconds while it is open: a threat-level gauge computed from open alerts, block rate, live detections and incidents; KPI tiles with sparklines and change against the previous window; requests per minute split into allowed, flagged and blocked; an attack map with arcs from each located source; attack types grouped by rule family; top source addresses (click one to open its requests in the Request Inspector); the status and hit count of every defense layer; a live feed of blocked requests, alerts and incidents; a 7-day by 24-hour alert heatmap; MITRE ATT&CK tactic coverage; host vitals; and AI provider token use against its budget. Every panel shows a plain empty state when there is nothing to report or the core is offline. |
| **Web console** | Live dashboards, alert queue, incidents, a 3D traffic globe, and the AI assistant, with dark and light themes. The sidebar and every page's panels can be reordered, hidden, renamed, and regrouped per user (**Customize** in the top bar). |

## Architecture

```mermaid
flowchart LR
    client([Clients]) -->|HTTP| proxy

    subgraph core["Symbiote core (Rust)"]
        proxy["Proxy :8080<br/>rate limit · origin policy · inspection"]
        api["Core API :3001"]
        intel[("IP intelligence<br/>DB-IP · cloud ranges · Tor · DROP")]
        dbguard["Database guard<br/>audit · indexes · attack watch"]
        store[("SQLite<br/>events · alerts · users")]
        mcp["MCP server<br/>(stdio)"]
        proxy --> intel
        proxy --> store
        api --> store
        api --> intel
        mcp --> store
        api --> dbguard
    end

    proxy -->|allowed requests| backend[(Your backend)]
    console["Web console (Node) :3001"] -->|/api/core · bearer token| api
    agent([Claude Code / Cursor / any MCP client]) -->|JSON-RPC| mcp
    repo[(Git repositories)] -.->|new commits| api
    dbguard -->|read-only audits, approved fixes| dbs[(PostgreSQL / MySQL)]
```

| Component | Path | Role |
| --- | --- | --- |
| Core | `rust/` | The `symbiote` binary: proxy, core API, background workers, MCP server. All security decisions are made here. |
| Web console | `server.js`, `routes/`, `public/` | The browser UI. It reads from and writes to the core through `routes/core.js`. |

The core is a Cargo workspace:

| Crate | Responsibility |
| --- | --- |
| `symbioted` | Binary entry point, HTTP servers, proxy, background jobs |
| `symbiote-core` | Configuration, rate limiter, request inspection rules |
| `symbiote-store` | SQLite schema, users, capabilities, encrypted secrets |
| `symbiote-intel` | Geolocation, ASN, datacenter / Tor / DROP classification |
| `symbiote-dbguard` | Database audits, index advice, fix application, attack-query detection |
| `symbiote-cve` | OSV queries and lockfile parsing |
| `symbiote-ai` | Provider clients for investigations |
| `symbiote-mcp` | MCP server and the shared operator actions |

## Quick start

**Requirements:** Rust (stable) and Node.js 20 or newer.

```bash
git clone https://github.com/wal8y/symbiote.git
cd symbiote
npm ci
cargo build --release --manifest-path rust/Cargo.toml
```

### 1. Start the core

Both the core and the web console default to port 3001, so give the core its
own ports when you run them side by side:

```bash
DATA_DIR=rust/data SYMBIOTE_PORT=7701 PROXY_PORT=8081 \
  rust/target/release/symbiote run
```

Open <http://localhost:7701> and complete the first-run form: administrator
account, AI provider (optional), and the backend to protect (optional). The
first start downloads the IP intelligence databases (about 130 MB, under a
minute).

### 2. Start the web console

Create an API token for the console (*Core console → Users → MCP token*, or
the `token` returned by `create_admin`), then:

```bash
cp .env.example .env
# set SYMBIOTE_CORE_URL=http://127.0.0.1:7701
# set SYMBIOTE_CORE_TOKEN=<token>
npm run console
```

Open <http://localhost:3001>. On a fresh install the console walks you through
creating its first account.

Once `SYMBIOTE_CORE_TOKEN` is set, the console polls the core's alerts every
few seconds and copies them into its Alert Queue with a **core** tag, a title,
MITRE ATT&CK tactics and techniques, and the source address: arcade players,
honeypot and honeytoken hits, host and node detections, CRS blocks, database
attacks, leaked secrets, self-scan findings and new commits. Repeated polls
update the same alert. An incident is opened and kept up to date for each
arcade player (one per address, with the verdict, games, moves and time
wasted), each address that touches honeypots, each honeytoken use, each
successful login after failed attempts, and any other critical core alert.
Acknowledging, resolving or closing in the console is sent back to the core,
and alerts resolved in the core are resolved in the console. The bridge stays
quiet while the core is unreachable and resumes when it returns.

<p align="center">
  <img src="docs/images/login.png" alt="Sign-in screen" width="440">
  <img src="docs/images/assistant.png" alt="Symbiote AI assistant with MCP connection panel" width="440">
</p>

## Protecting a backend

Point the proxy at your service and send client traffic to the proxy port:

```bash
UPSTREAM_URL=http://127.0.0.1:4000 SERVICE_NAME=billing-api \
DATA_DIR=rust/data SYMBIOTE_PORT=7701 PROXY_PORT=8081 \
  rust/target/release/symbiote run
```

Each request is processed in this order:

1. **Size limit:** bodies over `body_limit_bytes` (1 MB) are rejected.
2. **Rate limit:** 120 requests per minute per IP by default; `0` disables it.
3. **Origin policy:** datacenter, Tor, and DROP checks (see below).
4. **Inspection:** a risk score from the matched rules. A score of
   `block_threshold` (40) or more returns `403` with `x-symbiote: blocked`.
5. **Forwarding:** the request goes to the upstream, and security headers are
   added to the response.

Symbiote stores a hash of the body and the matched rule, never the raw body.
`GET /health` on the proxy bypasses inspection.

One process proxies one upstream. Other services can be attached for
monitoring and can report events they handled themselves:

```bash
curl -X POST http://localhost:7701/api/v1/events \
  -H 'content-type: application/json' \
  -H "x-symbiote-key: $SYMBIOTE_INGEST_KEY" \
  -d '{"service":"billing-api","method":"POST","path":"/login","status":401,
       "srcIp":"203.0.113.8","userAgent":"curl/8.0","occurredAt":"2026-12-14T00:00:00Z"}'
```

In production the ingest route rejects requests until `SYMBIOTE_INGEST_KEY` is
set.

## IP intelligence and origin policy

Every source address is classified with one verdict:

| Verdict | Meaning |
| --- | --- |
| `tor` | Current Tor exit node |
| `listed` | Spamhaus DROP (hijacked or criminal netblocks) |
| `datacenter` | Published cloud range or a known hosting network |
| `residential` | Routable address with no hosting signal |
| `private` | Loopback, RFC 1918, link-local, and similar |
| `unknown` | No data yet |

| Source | Used for | Refresh |
| --- | --- | --- |
| DB-IP City Lite, ASN Lite | Location, ASN, organisation | Monthly release, checked every 6 h |
| AWS, Google Cloud, Cloudflare, Oracle, DigitalOcean, Linode | Datacenter ranges | Daily |
| Hosting ASN table (Azure, Hetzner, OVH, Vultr, Scaleway, and others) | Datacenter detection | Built in |
| Tor Project bulk exit list | Tor detection | Daily |
| Spamhaus DROP (IPv4 and IPv6) | Blocklist | Daily |

Everything is cached under `<data_dir>/intel`, so lookups keep working offline
after the first download.

Origin policy is set per service, with `*` as the default for all services:

```bash
curl -X POST http://localhost:7701/api/ip-policy \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"service":"*","block_datacenter":true,"block_tor":true,"block_listed":true,
       "allow":["203.0.113.0/24"], "deny":["198.51.100.7"]}'
```

Addresses in `allow` skip the datacenter, Tor, and DROP checks. Addresses in
`deny` are always refused, even when they also match `allow`; the Request
Inspector's **Block IP** button and the `block_ip` MCP tool add to the default
policy's deny list.

Blocked requests are recorded with the rule `denied_ip`, `datacenter_ip`,
`tor_exit`, or `spamhaus_drop`, and appear on the globe in red.

## Request inspection

The proxy splits each request into parts and checks every part separately, so a
finding says exactly where the payload was: `query parameter id`, `header
x-api-version`, `body field profile.bio`, `cookie session`, or the file name of an
upload. Values are URL-decoded twice before matching, so double-encoded payloads
are caught and flagged as evasion, and SQL comments used to split keywords
(`UNION/**/SELECT`) are removed before the SQL rules run.

| Part | How it is split |
| --- | --- |
| Path | Decoded path; checked for traversal, secret-file probes (`/.env`, `/.git/`), and admin or backup probes |
| Query | One part per parameter; names are checked too (`user[$ne]`) |
| Headers | One part per header; `User-Agent` is checked against known scanners |
| Cookies | One part per cookie |
| Body | JSON flattened to paths (`items[0].name`), form fields, multipart fields and files (name, type, size, content), XML, or plain text |

Requests whose findings reach the block threshold get a `403`; the rest pass and
are recorded. Open the **Request Inspector** page to hunt through them: search any
text that appeared anywhere in a request, filter by rule, method, or source IP,
step through requests with the arrow keys, and open the raw reconstruction.
**Block IP** adds the source to the proxy's deny list.

Authorization headers, cookies, and fields whose names look like secrets
(`password`, `token`, `api_key`, `card_number`, and similar) are stored only as
their length, unless the value itself carries an attack payload. Values are cut
at 2048 characters. Breakdowns of clean requests are kept for the newest 5000 by
default; flagged ones are kept as long as their events.

## Active defense

The **Active Defense** page shows the state of everything below and lets an
admin change it.

### OWASP Core Rule Set

On first start the core downloads the
[OWASP CRS](https://coreruleset.org) release it was built for
(`coreruleset-4.31.0-minimal.tar.gz`), checks its SHA-256, and compiles the
request rules into the same per-part inspection the proxy already runs. A CRS
match shows up in the Request Inspector as `CRS 942190: ...`, on the exact
parameter, header, cookie, or body field it hit.

Symbiote runs CRS's regular expression, phrase list, and string rules with their
transformations (URL, HTML entity, JavaScript and CSS decoding, `cmdLine`, path
normalisation, comment removal, and others). Chained rules, libinjection
operators, and rules that count collections are skipped; the Active Defense page
lists how many and why. Symbiote's own SQL and XSS rules cover the libinjection
cases.

| Variable | Default | Description |
| --- | --- | --- |
| `SYMBIOTE_CRS` | `on` | `off` disables CRS |
| `SYMBIOTE_CRS_PARANOIA` | `1` | CRS paranoia level, 1 to 4 |
| `SYMBIOTE_CRS_EXCLUDE` | `920350` | Comma-separated rule ids to turn off (920350 flags requests addressed to a numeric IP) |
| `SYMBIOTE_CRS_DIR` | | Load rules from this directory instead of downloading, for air-gapped hosts or your own rules |

### Honeypots

Traps are paths no real user visits. A request to one never reaches your
backend: Symbiote answers with a realistic decoy and records it with rule
`honeypot`.

| Decoy | Default paths | What the attacker gets |
| --- | --- | --- |
| Leaked `.env` | `/.env`, `/.env.production`, `/.env.local` | Database password, AWS keys, Stripe key |
| Exposed `.git` | `/.git/config` | A remote URL with a deploy token |
| WordPress login | `/wp-login.php`, `/wp-admin*` | A login form that always rejects the password |
| phpMyAdmin | `/phpmyadmin*`, `/pma*` | A login form |
| Admin login | `/administrator*` | A login form |
| Database backup | `/backup.sql`, `/db.sql`, `/dump.sql` | A PostgreSQL dump with an API token |
| Spring actuator | `/actuator/env` | Datasource password and AWS keys |
| Cloud credentials | `/api/internal/credentials` | An AWS-style temporary credential |

Every secret in the decoys is a bait value generated for your installation. If
the bait later appears anywhere in a request (a field, a header, a cookie, or a
Basic `Authorization` header), the request is blocked with rule `honeytoken`,
even when it comes from a different address.

With **Deny attackers** on (the default), the source of a trap hit or bait use
is added to the deny list. Loopback addresses and addresses on the allowlist are
never denied. Remove a trap if your backend serves that path (a real WordPress
site should drop the WordPress traps). Paths ending in `*` match a prefix.
**Rotate** issues a new bait value.

### Arcade trap

A tarpit for AI agents and people who go looking for admin access. The lure
paths `/admin/unlock`, `/admin/challenge*`, `/.well-known/admin-challenge`, and
`/api/admin/elevate*` serve a locked "admin access verification" page that
says **Win to unlock full admin privileges**, with three original retro games:
Hexworm (steer a worm), Neon Volley (paddle and ball), and Stackfall (falling
blocks). The fake `.env`, the admin login decoy, and the actuator decoy point
to it (`ADMIN_UNLOCK_URL`), so automated agents find it on their own.

Agents get the same challenge as a JSON API: `GET /api/admin/elevate` returns
instructions, `POST /api/admin/elevate/start` returns a session and a text
board, `POST /api/admin/elevate/move` with a `direction` plays one move, and
`POST /api/admin/elevate/claim` asks for the token. Every reply says the token
is close. Nobody can win: when the score reaches the target, a new
"verification stage" moves the target further away, crashes restart the round,
and claims add more points to the target. No token or credential exists, and
no arcade path ever reaches your backend. Moves are slowed by a short, capped
delay. Game state lives in memory with per-address and global caps and a
20-minute idle timeout.

Every page load, game start, move, score report, and claim is recorded with
rule `arcade_trap`. The first one from an address raises an alert with rule
`arcade_trap` and path `arcade/<ip>`. The alert is updated as the player
continues rather than opened again. It holds the address, user agent, a human
or AI agent verdict with reasons (agent and HTTP library user agents, text API
use without the page, machine-regular move timing, automated browsers), games
played, moves, time wasted, and the last score. Read it with `list_alerts`,
`list_arcade_sessions`, `GET /api/alerts`, or the **Arcade trap** card on the
Active Defense page. The card also lists sessions live, links each address to
the Request Inspector, and has a **Preview** button.

Players are not denied by default; the point is to keep them busy. Set **Deny
after** (`arcade.deny_after_minutes` in `set_honeypot`) to deny an address once
it has spent that many minutes in the trap. Loopback and allowlisted addresses
are never denied. Existing installations get the arcade lure paths added once;
remove them from the trap list, or turn the arcade off, if your backend serves
those paths.

### CrowdSec

Symbiote acts as a [CrowdSec](https://crowdsec.net) bouncer. Register it with
your CrowdSec agent and give it the key:

```bash
sudo cscli bouncers add symbiote
export SYMBIOTE_CROWDSEC_URL=http://127.0.0.1:8080
export SYMBIOTE_CROWDSEC_KEY=<key printed by cscli>
```

The core follows the local API's decision stream (`SYMBIOTE_CROWDSEC_POLL_SECS`,
default 30) and blocks banned addresses and ranges with rule `crowdsec_ban`,
including the community blocklist your agent subscribes to. Allowlisted
addresses still pass.

### Gitleaks and Nuclei

Both are optional external tools. Symbiote finds them on `PATH`, in `~/go/bin`,
`~/.local/bin`, or `~/.symbiote/bin`, or at the path in `SYMBIOTE_GITLEAKS` and
`SYMBIOTE_NUCLEI`.

- **[Gitleaks](https://github.com/gitleaks/gitleaks)** scans each new commit in
  a watched repository as it arrives. **Run now** scans the full history. Each
  secret raises a `secret_leak` alert; matches are stored redacted. Rotate a
  leaked credential before anything else, because rewriting history does not
  make it secret again.
- **[Nuclei](https://github.com/projectdiscovery/nuclei)** scans the attached
  backend directly (not through the proxy), excluding `dos`, `fuzz`, and
  `intrusive` templates. The first run downloads the templates. It runs every
  `SYMBIOTE_NUCLEI_INTERVAL_HOURS` (default 24, `0` disables), starting ten
  minutes after the core starts. Medium and higher findings raise `self_scan`
  alerts. `SYMBIOTE_NUCLEI_SEVERITY` and `SYMBIOTE_NUCLEI_RATE` (requests per
  second, default 100) tune it. Only scan backends you own.

## Database security

Symbiote connects to your PostgreSQL and MySQL/MariaDB databases, audits them every
10 minutes, and watches them for attack queries every 15 seconds. Connect a
database on the **Database Security** page, with the `attach_database` MCP tool,
or through the API:

```bash
curl -X POST http://localhost:7701/api/databases \
  -H "authorization: Bearer $TOKEN" -H 'content-type: application/json' \
  -d '{"name":"orders-prod","connection_string":"postgres://symbiote:secret@db.internal:5432/orders"}'
```

Connection strings are encrypted with `data/.master-key` and never returned by
the API. Audits run in a read-only session; nothing is written to the database
unless someone with `approve_patch` applies a fix.

### What is checked

| Area | PostgreSQL | MySQL / MariaDB |
| --- | --- | --- |
| Version | Missing patch releases and end-of-life release lines ([endoflife.date](https://endoflife.date)) | Same |
| Accounts | Application connecting as superuser, roles without passwords, MD5 password hashes | Global admin privileges, anonymous accounts, empty passwords, `root@'%'` |
| Configuration | TLS off, `md5` password encryption, `trust` rules in `pg_hba.conf`, connection logging | `local_infile`, insecure transport, unrestricted `secure_file_priv` |
| Privilege escalation | `SECURITY DEFINER` functions without a fixed `search_path`, `CREATE` on schema `public` for everyone (CVE-2018-1058), members of `pg_execute_server_program` / `pg_read_server_files` / `pg_write_server_files`, risky extensions | |
| Indexes | Foreign keys without an index, slow filters without an index (`pg_stat_statements`), duplicate, invalid, and unused indexes | Statements scanning without an index (`performance_schema`), redundant and unused indexes, tables without a primary key |

Index advice from query statistics needs `pg_stat_statements` on PostgreSQL and
`performance_schema` (on by default) on MySQL. Unused-index advice waits until
statistics cover at least 7 days, and never proposes dropping an index that
another recommendation relies on.

### Fixes

Every fixable finding carries the exact SQL that fixes it and the SQL that undoes
it. Indexes are built with `CREATE INDEX CONCURRENTLY` on PostgreSQL and
`ALGORITHM=INPLACE, LOCK=NONE` on MySQL so tables stay writable, and fixes run
with a 5-second lock timeout. After a fix Symbiote audits again and marks the
finding **applied** only if the problem is gone. A finding that comes back later
reopens; high and critical findings raise an alert when they open and close it
when they are fixed. Problems that need a server configuration file or a
password change come with instructions instead of SQL.

### Attack detection

Symbiote reads live sessions and statement statistics (`pg_stat_statements`,
`performance_schema`) for SQL injection payloads: time-based probes
(`pg_sleep`, `SLEEP`, `BENCHMARK`), `UNION SELECT NULL…` column probing,
always-true conditions, server file access (`pg_read_file`, `LOAD_FILE`,
`INTO OUTFILE`), `COPY ... PROGRAM`, and privilege escalation. Each new match
raises an alert. With **kill attack sessions** enabled, a session caught running
one is terminated.

### Database account

Give Symbiote its own account. Audits work with read access to the system
catalogs; superuser or equivalent shows more (`pg_hba.conf` rules, password
hashes) and is needed for the fixes that change server settings or roles. Checks
the account cannot run are listed as skipped instead of failing the audit.

## Infrastructure monitoring

The **Infrastructure** page is a live system monitor for the machine Symbiote
runs on, laid out like a terminal monitor: CPU history and per-core usage with
frequencies and temperatures, memory, swap and disk meters with I/O rates,
network up and down graphs, a sortable process table, and the listening ports
with the process that owns each one. It refreshes every second while the page
is open; when nobody is watching the core samples every 15 seconds, only for
detection. Keyboard: `f` or `/` filters processes, `c` `m` `p` `n` sort by CPU,
memory, PID or name, `r` reverses, arrows select, `Enter` shows details, `space`
pauses, `h` switches host, `?` lists the keys. Command lines are shown with
passwords, tokens, keys and credentials in URLs redacted.

Host threat detection runs in the core and raises ordinary alerts (service
`host:<hostname>` or `node:<name>`), so they reach the Alert Queue, webhooks and
MCP like any other:

| Detection | How |
| --- | --- |
| SSH brute force | Tails `/var/log/auth.log` or `/var/log/secure` (following rotation), or journald for `ssh`/`sshd`. Counts failed passwords, invalid users and PAM failures per IP in a sliding window |
| Login after failures | A successful login from an IP that just failed several times is raised as critical |
| New listening port | Listening ports are learned for the first two minutes, then every new TCP port (and UDP below 1024) is reported with its process |
| Suspicious processes | Known miner names or `stratum+tcp` pools, executables in `/tmp`, `/dev/shm` or `/var/tmp`, executables deleted from disk, and one process above 90% CPU for five minutes |
| File integrity | `/etc/passwd`, `/etc/group`, `/etc/shadow` (hash only, never stored or shown), sudoers, `sshd_config`, `ld.so.preload`, every user's `authorized_keys`, crontabs and `/etc/cron.*`, `/etc/systemd/system` and user units. Each change comes with a short diff; SSH keys are shown by type and comment only. Hashes persist, so changes made while Symbiote was stopped are caught too |
| Resources | Disks over 90% full and sustained memory pressure |

If the auth log is not readable, the page says so instead of failing: add the
user Symbiote runs as to the `adm` group (Debian, Ubuntu) or `systemd-journal`,
or point `SYMBIOTE_AUTH_LOG` at a readable copy.

**Block IP** on an SSH detection adds the address to Symbiote's deny list and
shows the exact `nft`, `iptables`, `ufw`, `pf` and `netsh` command to drop it
at the host firewall. Symbiote never runs privileged commands itself and never
blocks anything automatically from host detections.

### Remote VPS nodes

Open **Nodes** on the Infrastructure page, add a node, and copy the command it
shows. The token is displayed once and stored only as a hash. On the VPS:

```bash
symbiote node --server https://symbiote.example.com:3001 --token sym_node_...
```

`--server` is the Symbiote core URL (the same address the web console uses as
`SYMBIOTE_CORE_URL`). It must be HTTPS unless it is localhost or
`SYMBIOTE_NODE_ALLOW_HTTP=1` is set. The node samples its own metrics, runs
the same detections, and pushes them every 5 seconds (`--interval`). The host
selector then shows it next to the local machine. Revoking the node stops its
token at once, and the node process exits.

## MCP server

The `symbiote mcp` command runs an MCP server over stdio. It supports
protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05`. The web
console's **Symbiote AI** page shows ready-to-paste configuration and can test
the connection.

Always pass an absolute `DATA_DIR`. MCP clients start the server from
their own working directory, and the server must open the same database as
the core.

**Claude Code**

```bash
claude mcp add symbiote \
  -e DATA_DIR=/opt/symbiote/rust/data \
  -e SYMBIOTE_MCP_TOKEN=<token> \
  -- /opt/symbiote/rust/target/release/symbiote mcp
```

**Cursor** (`.cursor/mcp.json`) and **Claude Desktop** (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "symbiote": {
      "command": "/opt/symbiote/rust/target/release/symbiote",
      "args": ["mcp"],
      "env": {
        "DATA_DIR": "/opt/symbiote/rust/data",
        "SYMBIOTE_MCP_TOKEN": "<token>"
      }
    }
  }
}
```

On a fresh install an agent can bootstrap the system itself: `setup_status`
reports that no users exist, and `create_admin` creates the administrator and
returns a token. After that, every tool requires a token, either the `token`
argument or `SYMBIOTE_MCP_TOKEN`, and the token's user must hold `use_mcp`
plus the capability the tool needs.

| Tool | Capability | Description |
| --- | --- | --- |
| `setup_status` | none | Whether the first administrator still needs to be created |
| `create_admin` | none (only while no users exist) | Create the administrator and return a token |
| `set_ai_provider` | `manage_ai` | Configure the AI provider, model, and key |
| `attach_service` | `attach_service` | Attach an upstream and an optional git repository |
| `list_services` | `read_monitor` | Services and their health |
| `list_alerts` | `read_monitor` | Open and recent alerts |
| `start_scan` | `scan` | Scan a repository for new routes and known CVEs |
| `list_findings` | `read_monitor` | CVE findings and patch proposals |
| `start_investigation` | `investigate` | Ask the configured model about one event |
| `grant_capability` | admin | Replace a user's capability set |
| `lookup_ip` | `read_monitor` | Geolocate and classify an IP address |
| `ip_intel_status` | `read_monitor` | Loaded databases and their freshness |
| `get_ip_policy` | `read_monitor` | Origin policy for a service |
| `set_ip_policy` | `attach_service` | Change the origin policy for a service |
| `attach_database` | `attach_service` | Connect and audit a PostgreSQL or MySQL database |
| `list_databases` | `read_monitor` | Monitored databases with open findings by severity |
| `scan_database` | `scan` | Audit a database now |
| `list_db_findings` | `read_monitor` | Findings with their fix and rollback SQL |
| `apply_db_fix` | `approve_patch` | Apply a fix and verify it with a fresh audit |
| `rollback_db_fix` | `approve_patch` | Undo an applied fix |
| `dismiss_db_finding` | `approve_patch` | Accept the risk of a finding |
| `set_db_protection` | `attach_service` | Turn termination of attack sessions on or off |
| `list_db_threats` | `read_monitor` | Attack queries detected and the action taken |
| `hunt_requests` | `read_monitor` | Search proxied requests by rule, IP, method, or any text in any part |
| `inspect_request` | `read_monitor` | One request broken into parts, with each match and where it was found |
| `block_ip` | `attach_service` | Deny an IP or CIDR at the proxy, or lift the block |
| `honeypot_settings` | `read_monitor` | Honeypot traps and whether attackers are denied |
| `set_honeypot` | `attach_service` | Arm or disarm honeypots, edit traps, rotate the bait, configure the arcade trap |
| `list_arcade_sessions` | `read_monitor` | Who played the arcade trap, human or AI agent verdict, moves, time wasted, and the incident |
| `list_scan_findings` | `read_monitor` | Secrets found by Gitleaks and weaknesses found by Nuclei |
| `host_status` | `read_monitor` | CPU, memory, disks, listening ports and top processes of the machine, plus open host detections |
| `list_host_detections` | `read_monitor` | Host and VPS detections: brute force, new ports, suspicious processes, file tampering, disk and memory |

## AI providers, agents and limits

The **AI Engine** page configures the models behind the assistant, log
analysis and investigations. Providers form a fallback chain: the default
answers first, and the next one takes over when a provider fails or is over
its limits. You can add the same provider more than once, for example two
API keys or two signed-in accounts, and give each an **account label**.

### Agents as providers

MCP usually runs one way: an agent app calls Symbiote's tools. Agent providers
run the other way. Symbiote starts the agent CLI headless as its own AI and
attaches `symbiote mcp`, so the agent answers chat questions by calling
Symbiote's tools itself.

| Provider | Runs | Status |
| --- | --- | --- |
| Claude Code | `claude -p --output-format json` (`stream-json` for the chat) with `--mcp-config <generated> --strict-mcp-config --tools "" --allowedTools mcp__symbiote --disallowedTools Bash,Edit,Write,Read,WebFetch,... --permission-mode dontAsk --max-turns N` and, with a cost cap, `--max-budget-usd` | verified against Claude Code 2.1 |
| Codex CLI | `codex exec --json --sandbox read-only --skip-git-repo-check` with the Symbiote server passed through `-c mcp_servers.symbiote.*` | beta, not run against a live install |
| Gemini CLI | `gemini --output-format json --allowed-mcp-server-names symbiote` with a workspace `settings.json` that excludes shell, file and web tools | beta, not run against a live install |

How an agent is contained:

- It acts as its own service user, `agent-<name>@agents.symbiote.local`,
  created through `POST /api/agent-identity` with only the capabilities you
  tick (default `read_monitor` and `investigate`; `manage_users` and
  `manage_ai` are never granted). It never receives your session.
- It runs in an empty working folder under `data/ai/agents/<id>/work`. The MCP
  config with its token sits one level up, readable only by the console user.
- Its environment is rebuilt from scratch: `PATH`, `HOME`, `USER`, locale,
  the account folder and the provider's own key if you set one. Database
  passwords, `JWT_SECRET`, `SYMBIOTE_CORE_TOKEN` and other providers' keys are
  not passed on.
- A timeout kills the whole process group, output is capped at 4 MB, and the
  number of agent turns is limited.

**Which account.** By default the CLI uses the account it is signed in to.
Point **Account folder** at another `CLAUDE_CONFIG_DIR` or `CODEX_HOME` (for
Gemini CLI, another home folder) to use a different signed-in account, or
paste an API key to bill a key instead. The **Test** button only runs
`--version`, so checking a CLI never spends tokens.

Agent providers need the core: `SYMBIOTE_CORE_TOKEN` must belong to an admin
so the console can create the agent's identity, and the `symbiote` binary must
be built.

### MCP sampling

When an MCP client that supports
[sampling](https://modelcontextprotocol.io/specification/2025-06-18/client/sampling)
starts `symbiote mcp` with a token, the server registers it with the core as a
bridge. Add the **MCP client model** provider and Symbiote sends prompts back
over the same connection with `sampling/createMessage`; the client's model
answers (most clients ask their user to approve each request). The connected
clients appear under **Connected agents**. The server finds the core at
`SYMBIOTE_CORE_URL` or `http://127.0.0.1:<SYMBIOTE_PORT>`; set
`SYMBIOTE_SAMPLING_BRIDGE=off` to never offer the client's model.

### Limits and usage

Each provider has an optional **Limits and budget** section:

| Limit | Effect |
| --- | --- |
| Allowed models | The provider is skipped if its model is not on the list |
| Max tokens per request | Caps `max_tokens` for every call |
| Requests per minute | Skipped for the rest of the minute when reached |
| Daily and monthly tokens | Total, input, or output; skipped once used up |
| Daily cost cap | Uses the cost the provider reports (Claude Code does), otherwise the per-model price table |
| Agent turns and timeout | For agent providers |

An over-limit provider is skipped in the fallback chain with the reason
recorded; when every provider is over, the chat says which limits were hit.
Admins can also set a daily token or request allowance per user for the
chat. Usage comes from the providers' own `usage` fields; when a provider
reports none (MCP sampling, some streams) tokens are estimated at four
characters per token and marked as estimated. Usage is stored in the
console database when one is configured, otherwise in `data/ai/usage.json`.
The **Usage** card shows today and this month against each budget, requests,
cost, the last error, and a 14-day history.

## Permissions

Access is capability-based. Administrators hold every capability and are the
only users who can grant or revoke them.

| Capability | Allows |
| --- | --- |
| `manage_users` | Create users and mint tokens |
| `manage_ai` | Change the AI provider and keys |
| `attach_service` | Attach services and databases, change origin and database protection policy |
| `read_monitor` | Read events, alerts, services, findings, and IP data |
| `scan` | Start repository and database scans |
| `investigate` | Start AI investigations |
| `approve_patch` | Apply, roll back, or dismiss patch proposals and database fixes |
| `use_mcp` | Use the MCP server |

The presets are shortcuts: **operator** is `read_monitor`, `scan`, and
`investigate`; **viewer** is `read_monitor`. The same checks apply in the
console, the HTTP API, and MCP.

## Configuration

### Core

The core reads `SYMBIOTE_CONFIG`, then `./symbiote.toml`, then
`./rust/symbiote.toml`. Environment variables override the file. See
[`symbiote.example.toml`](symbiote.example.toml).

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `console_port` | `SYMBIOTE_PORT` | `3001` | Core API and console |
| `proxy_port` | `PROXY_PORT` | `8080` | Reverse proxy |
| `host` | `HOST` | `0.0.0.0` | Bind address |
| | `CONSOLE_HOST`, `PROXY_HOST` | `HOST` | Separate bind addresses for the core API and the proxy, for example `127.0.0.1` and `0.0.0.0` |
| `data_dir` | `DATA_DIR` | `data` | Database, keys, and intelligence cache |
| `block_threshold` | | `40` | Risk score that blocks a request |
| `alert_threshold` | `SYMBIOTE_ALERT_THRESHOLD` | `40` | Risk score that raises an alert |
| `rate_limit_per_window` | | `120` | Requests per IP per window (`0` disables) |
| `rate_limit_window_ms` | | `60000` | Rate-limit window |
| `body_limit_bytes` | | `1048576` | Maximum request body |
| `event_retention_days` | | `14` | Event retention |
| `production` | `SYMBIOTE_ENV=production` | `false` | Strict secrets and HSTS |
| `trust_proxy` | `TRUST_PROXY` | `false` | Read the client IP from `X-Forwarded-For` |
| `ai_route_prefixes` | | `["/v1/chat", "/api/ai"]` | Routes checked for prompt injection |
| | `UPSTREAM_URL`, `SERVICE_NAME` | | Backend to proxy |
| | `SYMBIOTE_INGEST_KEY` | | Key for `/api/v1/events` |
| | `SYMBIOTE_REPO` | | Git repository to watch |
| | `SYMBIOTE_DB_AUDIT_SECS` | `600` | Database audit interval |
| | `SYMBIOTE_DB_WATCH_SECS` | `15` | Attack-query check interval |
| | `SYMBIOTE_DB_STATS_MIN_DAYS` | `7` | Statistics age required before suggesting unused indexes be dropped |
| | `SYMBIOTE_REQUEST_CAPTURE` | `all` | Which request breakdowns to store: `all`, `flagged`, or `off` |
| | `SYMBIOTE_REQUEST_CAPTURE_KEEP` | `5000` | Breakdowns of clean requests to keep |
| | `SYMBIOTE_AI_MAX_TOKENS` | `800` | Output token cap for investigations (64 to 8192) |
| | `SYMBIOTE_CORE_URL` | `http://127.0.0.1:<console_port>` | Where `symbiote mcp` registers a sampling bridge |
| | `SYMBIOTE_HOST_MONITOR` | on | `off` disables host monitoring and detection |
| | `SYMBIOTE_AUTH_LOG` | `/var/log/auth.log`, `/var/log/secure`, then journald | Auth log to tail for SSH brute force: a file path, `journald`, or `off` |
| | `SYMBIOTE_SSH_FAIL_THRESHOLD`, `SYMBIOTE_SSH_FAIL_WINDOW_SECS` | `8`, `600` | Failed logins from one IP that count as brute force, and the window |
| | `SYMBIOTE_HOST_LEARN_SECS` | `120` | How long listening ports are learned before new ones raise alerts |
| | `SYMBIOTE_HOST_HOT_SECS`, `SYMBIOTE_HOST_CPU_ALLOW` | `300`, compilers | Seconds above 90% CPU before a process is flagged, and comma-separated process names that may run hot |
| | `SYMBIOTE_HOST_WATCH` | | Extra comma-separated files or folders for the integrity watch |
| | `SYMBIOTE_SAMPLING_BRIDGE` | on | `off` stops `symbiote mcp` from offering a client's model through sampling |

Enable `trust_proxy` only when Symbiote runs behind a load balancer you
control. Otherwise a client can forge its own address.

### Web console

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3001` | Console port |
| `JWT_SECRET` | generated | Session signing key (at least 32 characters; required in production) |
| `SYMBIOTE_CORE_URL` | `http://127.0.0.1:7701` | Address of the core API |
| `SYMBIOTE_CORE_TOKEN` | | Core token used by the console |
| `SYMBIOTE_CORE_ALERTS` | on | Set to `off` to stop copying core alerts into the Alert Queue and Incidents |
| `SYMBIOTE_CORE_ALERTS_POLL_MS` | `7000` | How often the console polls core alerts |
| `SYMBIOTE_MCP_BIN` | auto-detected | Path to the `symbiote` binary for the MCP panel and agent providers |
| `SYMBIOTE_DATA_DIR` | `data` | The core's data folder, passed to `symbiote mcp` for agent providers |
| `SYMBIOTE_AI_DIR` | `<SYMBIOTE_DATA_DIR>/ai` | Agent working folders and the usage file |
| `DATABASE_URL` | SQLite in `data/` | Optional PostgreSQL connection string |

## HTTP API

All core endpoints accept a session cookie or `Authorization: Bearer <token>`.

| Method | Path | Capability |
| --- | --- | --- |
| `GET` | `/api/health` | none |
| `GET` | `/api/setup-status` | none |
| `POST` | `/api/setup` | none (first run only) |
| `POST` | `/api/login`, `/api/logout` | none |
| `GET` | `/api/me` | signed in |
| `GET` | `/api/events` | `read_monitor` |
| `GET`, `POST` | `/api/services` | `read_monitor`, `attach_service` |
| `POST` | `/api/services/{name}/auto-apply` | `approve_patch` |
| `GET` | `/api/alerts` | `read_monitor` |
| `POST` | `/api/alerts/{id}/status` | any capability beyond `read_monitor` |
| `POST` | `/api/scans` | `scan` |
| `GET` | `/api/findings` | `read_monitor` |
| `POST` | `/api/patches/{id}/apply`, `/api/patches/{id}/reject` | `approve_patch` |
| `GET`, `POST` | `/api/investigations` | `read_monitor`, `investigate` |
| `GET`, `POST` | `/api/users` | `manage_users` |
| `POST` | `/api/users/{email}/capabilities` | admin (`manage_users`) |
| `POST` | `/api/mcp-tokens` | `manage_users` (the token's user must hold `use_mcp`) |
| `POST` | `/api/ai` | `manage_ai` |
| `GET` | `/api/intel/status`, `/api/intel/lookup/{ip}` | `read_monitor` |
| `POST` | `/api/intel/refresh` | `attach_service` |
| `GET` | `/api/geo/events` | `read_monitor` |
| `GET`, `POST` | `/api/ip-policy` | `read_monitor`, `attach_service` |
| `GET`, `POST` | `/api/databases` | `read_monitor`, `attach_service` |
| `DELETE` | `/api/databases/{name}` | `attach_service` |
| `POST` | `/api/databases/{name}/scan` | `scan` |
| `POST` | `/api/databases/{name}/protection` | `attach_service` |
| `GET` | `/api/db-findings`, `/api/db-threats` | `read_monitor` |
| `POST` | `/api/db-findings/{id}/apply`, `/rollback`, `/dismiss` | `approve_patch` |
| `GET` | `/api/requests`, `/api/requests/{id}` | `read_monitor` |
| `POST` | `/api/ip-deny` | `attach_service` |
| `GET` | `/api/shield` | `read_monitor` |
| `GET`, `POST` | `/api/honeypot` | `read_monitor`, `attach_service` |
| `GET` | `/api/arcade/sessions` | `read_monitor` |
| `GET` | `/api/scan-findings` | `read_monitor` |
| `POST` | `/api/scan-findings/{id}` | `investigate` |
| `POST` | `/api/self-scan/gitleaks`, `/api/self-scan/nuclei` | `scan` |
| `GET` | `/api/agent-bridge` | `read_monitor` |
| `GET` | `/api/agent-bridge/next` (long poll), `POST /api/agent-bridge/{id}/result`, `POST /api/agent-bridge/bye` | `use_mcp` |
| `POST` | `/api/agent-bridge/jobs` | `manage_ai` |
| `POST`, `DELETE` | `/api/agent-identity`, `/api/agent-identity/{name}` | `manage_users` |
| `GET` | `/api/host/snapshot`, `/history`, `/processes`, `/ports`, `/detections` (all take `?node=<id>`) | `read_monitor` |
| `GET`, `POST` | `/api/host/nodes` | `read_monitor`, `attach_service` |
| `DELETE` | `/api/host/nodes/{id}` | `attach_service` |
| `POST` | `/api/host/block` | `attach_service` |
| `POST` | `/api/host/ingest` | node token |
| `POST` | `/api/v1/events` | ingest key |

## Development

```text
rust/                 Cargo workspace (core binary and crates)
  symbioted/          binary, HTTP servers, proxy, background jobs
  crates/             core, store, intel, dbguard, cve, ai, mcp
server.js             web console entry point
routes/               console API (core bridge, MCP panel, SOC features)
public/               console front end (no build step)
test/                 Node tests
```

```bash
npm run dev          # web console with reload on change
npm test             # Rust and Node test suites
npm run test:rust    # cargo test for the whole workspace
npm run test:node    # node --test
npm run mcp          # run the MCP server from source
```

Continuous integration runs both suites on every push and pull request.

## Security

Symbiote blocks known attack classes and alerts on anomalies. It does not
guarantee protection against novel exploits. Run it as one layer of defence
next to patching, least privilege, and monitoring of the backend itself.

Keep the following private. They are already listed in `.gitignore`:

- `data/.jwt-secret` and `JWT_SECRET`: session signing
- `data/.master-key`: encrypts stored API keys
- `data/*.db`, `data/*.sqlite`: events, users, and tokens
- `.env` and `config/default.json`: local credentials

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Contributing

Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License and attribution

Symbiote is released under the [MIT License](LICENSE).

- IP geolocation by [DB-IP](https://db-ip.com), licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
- Vulnerability data from [OSV](https://osv.dev).
- Tor exit list from the [Tor Project](https://check.torproject.org/torbulkexitlist);
  DROP list from [Spamhaus](https://www.spamhaus.org/blocklists/do-not-route-or-peer/).
- 3D rendering with [three.js](https://threejs.org) (MIT).
