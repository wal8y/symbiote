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
![Rust](https://img.shields.io/badge/built%20with-Rust-7e22ce.svg)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-7e22ce.svg)

</div>

<p align="center">
  <img src="docs/images/global-traffic.png" alt="Global Traffic: request origins on a 3D globe with origin policy controls" width="900">
</p>

---

## Install

Symbiote is one self-contained binary: the dashboard, the API, the proxy and the
setup wizard. No Node.js, no database server.

**Linux and macOS**

```bash
curl -fsSL https://raw.githubusercontent.com/wal8y/symbiote/main/install.sh | sh
```

**Windows (PowerShell 5 or later)**

```powershell
irm https://raw.githubusercontent.com/wal8y/symbiote/main/install.ps1 | iex
```

The installer downloads the release binary for your system and architecture
(`symbiote-linux-x86_64`, `-linux-aarch64`, `-macos-x86_64`, `-macos-aarch64`,
`-windows-x86_64.exe`), refuses to install it unless it matches the published
`.sha256`, and puts it in `~/.local/bin` or, if you pick it, `/usr/local/bin`
(it shows the `sudo` command and asks first). On Windows it goes to
`%LOCALAPPDATA%\Programs\Symbiote` on your user PATH. When no release exists for
your platform, or with `sh install.sh --from-source` (`SYMBIOTE_FROM_SOURCE=1` on
Windows), it clones the repository and builds with `cargo`. Then it starts
`symbiote setup`. `--no-setup` (`SYMBIOTE_NO_SETUP=1`) installs only;
`--version v2.0.0` pins a release.

`symbiote setup` is a full-screen terminal wizard. It detects the system, finds the
listening services, Docker containers, compose files and the framework of the
project in the current directory, asks what you are protecting and which AI
provider to use (OpenAI, Anthropic, Gemini, DeepSeek, xAI, Ollama, any
OpenAI-compatible endpoint, the Claude Code, Codex or Gemini CLI agents, or an MCP
client only), creates the administrator with a generated password that is shown
once, writes the configuration, starts Symbiote in front of the backend and checks
that a clean request passes and an injection probe is blocked. It then shows the
exact port takeover commands and applies them only after a yes. At the end it
prints a one-time link, `http://<host>:<console-port>/symbioticdashboard?key=...`,
that signs you in once and expires after 15 minutes. `symbiote key` prints a new
one.

For automation, every question has a flag:

```bash
symbiote setup --yes --upstream http://127.0.0.1:3000 --service-name shop \
  --email admin@example.com --provider anthropic --console-port 3001 --proxy-port 8081 \
  --no-takeover --no-service
```

The API key comes from `SYMBIOTE_AI_API_KEY` and a chosen admin password from
`SYMBIOTE_ADMIN_PASSWORD`, so neither appears in the process list. `--answers
FILE` reads the same answers from a JSON object, `--dry-run` shows what would
change, and `--plain` (or any non-terminal) uses plain line-by-line prompts.

| Command | What it does |
| --- | --- |
| `symbiote setup` | the wizard above; safe to run again |
| `symbiote status` | what is running, the ports, the takeover, the service and the access key |
| `symbiote start` / `stop` | run Symbiote in the background (`symbiote up` runs it in the foreground) |
| `symbiote key` | a new one-time dashboard link |
| `symbiote inject` / `uninject` | apply or undo the port takeover and compose edits (`--dry-run`, `--all`) |
| `symbiote service install` / `uninstall` | start at boot |

### Docker

```bash
UPSTREAM_URL=http://host.docker.internal:3000 docker compose up -d --build
docker compose exec symbiote symbiote key --host localhost
```

The image is the single binary on `distroless/cc`, runs as a non-root
user with a read-only root filesystem, keeps its database in the `symbiote_data`
volume, publishes the console on `127.0.0.1:3001` and the proxy on `8080`. Set
`SYMBIOTE_ENV=production` (with a `JWT_SECRET` of at least 32 characters)
when the console is served over HTTPS. `.env.example` lists the variables
`docker compose` passes through.

### What the installer changes

| Change | Where | Undo |
| --- | --- | --- |
| The `symbiote` binary | `~/.local/bin/symbiote` or `/usr/local/bin/symbiote` (`%LOCALAPPDATA%\Programs\Symbiote` on Windows) | delete the file |
| Configuration and the undo record (mode 0600) | `~/.config/symbiote` (`symbiote.toml`, `state.json`), `~/Library/Application Support/symbiote`, or `%APPDATA%\Symbiote` | delete the folder |
| Database, logs and the one-time key | `~/.local/share/symbiote`, `~/Library/Application Support/symbiote`, or `%LOCALAPPDATA%\symbiote` (or `DATA_DIR`) | delete the folder |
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
- [Reports](#reports)
- [SIEM and notifications](#siem-and-notifications)
- [Response playbooks](#response-playbooks)
- [Detections: Sigma and threat intel](#detections-sigma-and-threat-intel)
- [MCP server](#mcp-server)
- [AI providers, agents and limits](#ai-providers-agents-and-limits)
- [Permissions](#permissions)
- [Single sign-on](#single-sign-on)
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
| **Detections** | Sigma rules (35 built-in, your own, and an opt-in import of the SigmaHQ webserver and Linux rules) evaluated on every proxied request, the host auth log and Symbiote's own alerts, plus threat intel feeds (abuse.ch, OTX, MISP, TAXII 2.1, CSV) matched against client IPs, domains, URLs and uploaded file hashes. Each rule or feed alerts, blocks or only logs. |
| **MCP** | 43 tools over stdio, authenticated with per-user bearer tokens. |
| **Response playbooks** | No-code automation: when an alert, incident, honeypot catch or schedule fires, run a list of steps such as block the IP for 24 hours, notify a channel, open an incident, ask the AI for a summary, or wait for a human to approve. Built in a visual editor with dry runs, version history and a full log of every run. |
| **Command Center** | A live SOC overview that streams from the core every few seconds while it is open: a threat-level gauge computed from open alerts, block rate, live detections and incidents; KPI tiles with sparklines and change against the previous window; requests per minute split into allowed, flagged and blocked; an attack map with arcs from each located source; attack types grouped by rule family; top source addresses (click one to open its requests in the Request Inspector); the status and hit count of every defense layer; a live feed of blocked requests, alerts and incidents; a 7-day by 24-hour alert heatmap; MITRE ATT&CK tactic coverage; host vitals; and AI provider token use against its budget. Every panel shows a plain empty state when there is nothing to report or the core is offline. |
| **Web console** | Live dashboards, alert queue, incidents, a 3D traffic globe, and the AI assistant, with dark and light themes. The sidebar and every page's panels can be reordered, hidden, renamed, and regrouped per user (**Customize** in the top bar). |

## Architecture

```mermaid
flowchart LR
    client([Clients]) -->|HTTP| proxy

    subgraph core["Symbiote core (Rust)"]
        proxy["Proxy :8080<br/>rate limit · origin policy · inspection"]
        api["Dashboard and API :3001"]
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
    browser([Browser]) -->|dashboard · session cookie| api
    agent([Claude Code / Cursor / any MCP client]) -->|JSON-RPC| mcp
    repo[(Git repositories)] -.->|new commits| api
    dbguard -->|read-only audits, approved fixes| dbs[(PostgreSQL / MySQL)]
```

| Component | Path | Role |
| --- | --- | --- |
| Core | `rust/` | The `symbiote` binary: proxy, dashboard and API server, background workers, MCP server, setup wizard and CLI. All security decisions are made here. |
| Dashboard | `public/` | The browser UI (plain HTML, CSS and JavaScript, no build step). `rust/symbioted/build.rs` embeds it into the binary. |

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
| `symbiote-host` | Host metrics, threat detection, remote node tokens |
| `symbiote-behavior` | Behavioral profiles and anomaly detection |

### Architecture: one binary

Symbiote is a single runtime: `symbiote run` serves the dashboard in `public/`, every `/api/*` route, the proxy and the background workers from one Rust process on SQLite. Every build embeds `public/` into the binary. While you work on the front end, set `SYMBIOTE_WEB_DIR=public` and the files are read from disk, so a browser reload picks up your edits without a rebuild.

The console listens on `127.0.0.1:3001` by default. Set `CONSOLE_HOST=0.0.0.0` (or `HOST`) to reach it from other machines. The proxy listens on `0.0.0.0:8080`. Data lives in `DATA_DIR`, which defaults to `~/.local/share/symbiote` (or `./data` if a database is already there). `symbiote key [--ttl 15] [--host example.com]` prints a one-time sign-in link for the first admin.

A feature lives in its own module and plugs in at three points, one line each:

| What | Where | How |
| --- | --- | --- |
| HTTP routes | `rust/symbioted/src/features.rs` | Your module exposes `pub fn routes() -> Router<AppState>`; add `.merge(crate::yours::routes())`. |
| Tables | `rust/crates/symbiote-store/src/migrations.rs` | Your `src/yours.rs` has `pub(crate) async fn migrate(pool)` that calls `migrations::apply(pool, SCHEMA)` (and `add_column` for later columns), plus its own `impl Store { … }`; add `crate::yours::migrate(pool).await?;`. |
| Module | `rust/symbioted/src/lib.rs`, `rust/crates/symbiote-store/src/lib.rs` | `mod yours;` and the `pub use` for any types other crates need. |

Shared helpers in `symbioted`:

| Module | Use it for |
| --- | --- |
| `auth` | `CurrentUser`, `RequireAnalyst`, `RequireAdmin` and `WriterFor` extractors. Roles are `Viewer < Analyst < Admin`, mapped onto the capability presets that MCP tokens also use. |
| `api` | `ApiResult`, `ApiError` and `ok(data)` / `ok_with(json!({..}))` for the `{ success, data, error }` envelope the dashboard reads. |
| `audit` | `audit::record(&state, Actor::from(&user), "thing.change", Some(("thing", id)), json!({..}))`. |
| `bus`, `sse` | `state.bus.publish(topic, data)` for live events; `sse::topics`, `sse::bus` and `sse::poll` turn them into `EventSource` endpoints with heartbeats, a per-user stream cap and clean shutdown. |
| `jobs` | `jobs::every(&state, "name", period, first_delay, |state| async { .. })` for background work that stops on shutdown. |
| `ext` | `state.ext.get::<YourState>()` for module-local in-memory state without touching `AppState`. |
| Settings | `store.setting_json`, `set_setting_json`, `setting_or`, and `set_secret_setting` / `secret_setting` (encrypted at rest). |

Sessions are server-side rows behind an HttpOnly `SameSite=Lax` cookie. State-changing requests must come from the dashboard's own origin and carry the `X-CSRF-Token` header. `public/api-client.js` adds the header to every same-origin `fetch`. Bearer tokens (MCP, CLI) skip the cookie checks.

## Quick start

To run from source you need only a stable Rust toolchain.

```bash
git clone https://github.com/wal8y/symbiote.git
cd symbiote
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/symbiote setup
```

`symbiote setup` is the same wizard the installer runs. To start Symbiote
without the wizard:

```bash
UPSTREAM_URL=http://127.0.0.1:3000 SERVICE_NAME=shop \
  rust/target/release/symbiote run
```

Open <http://localhost:3001> and create the administrator account on the
first-run page. Send client traffic to the proxy on port 8080. The first start
downloads the IP intelligence databases (about 130 MB, under a minute).

Every detection lands in one alert store. Alerts get a title, MITRE ATT&CK
tactics and techniques and the source address: arcade players, honeypot and
honeytoken hits, host and node detections, CRS blocks, database attacks, leaked
secrets, self-scan findings and new commits. Repeats update the same alert. An
incident is opened and kept up to date for each arcade player (one per
address, with the verdict, games, moves and time wasted), each address that
touches honeypots, each honeytoken use, each successful login after failed
attempts, and any other critical alert. Acknowledging, resolving or closing
works the same from the dashboard, the HTTP API and MCP.

<p align="center">
  <img src="docs/images/login.png" alt="Sign-in screen" width="440">
  <img src="docs/images/assistant.png" alt="Symbiote AI assistant with MCP connection panel" width="440">
</p>

## Protecting a backend

Point the proxy at your service and send client traffic to the proxy port:

```bash
UPSTREAM_URL=http://127.0.0.1:4000 SERVICE_NAME=billing-api PROXY_PORT=8081 \
  symbiote run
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
curl -X POST http://localhost:3001/api/v1/events \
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
curl -X POST http://localhost:3001/api/ip-policy \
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
curl -X POST http://localhost:3001/api/databases \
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

`--server` is the address of the central Symbiote dashboard. It must be HTTPS unless it is localhost or
`SYMBIOTE_NODE_ALLOW_HTTP=1` is set. The node samples its own metrics, runs
the same detections, and pushes them every 5 seconds (`--interval`). The host
selector then shows it next to the local machine. Revoking the node stops its
token at once, and the node process exits.

## Reports

The **Reports** page (Platform, next to Audit Trail) builds reports from live
data on demand or on a schedule. Every report is a standalone HTML file with
inline CSS and SVG charts that prints cleanly, a PDF written by Symbiote
itself (no headless browser or external tool; the binary stays
self-contained), and a CSV file for every table.

| Report | Contents |
| --- | --- |
| Executive summary | Posture score, peak threat level and its daily trend, top detections and attacking sources, blocked vs allowed traffic, incidents opened and closed, MTTD (alert to acknowledgement) and MTTR (alert to resolution), honeypot, honeytoken and arcade catches, AI usage |
| SOC operations | Alerts per day, by severity, status and detection rule; analyst activity from the audit trail; SLA breaches; the full alert register |
| MITRE ATT&CK coverage | Techniques observed in alerts against the detections Symbiote ships for each tactic, as a matrix, plus tactics with no detection yet |
| Compliance evidence pack | User and access review (role, custom role, sign-in method, MFA, SSO links, active API tokens and sessions, last login, review flags, sign-off line) and the audit trail export |

**Generate now** picks a type, a period (24 hours to 366 days, or a custom
range), the timezone used for every time in the report, the formats, and
optionally notification destinations to send it to right away. Viewers can
read and download reports; analysts and admins generate and schedule them.

**Schedules** run daily, weekly (pick the weekday) or monthly (day 1-28) at a
local time in any IANA timezone; daylight-saving gaps move the run to the
first valid minute and repeated hours run once. Each run covers the period
since the previous one (24 hours, 7 days, or one calendar month), stores the
report in the history and sends it to the chosen destinations from
Integrations through the notification system: the subject, headline and key
figures go in the message body, with the HTML report inline and the PDF and
HTML attached where the destination supports attachments (email). **Run now**
triggers a schedule immediately.

The history keeps generated reports for 180 days and at most 500 reports by
default; admins change both on the page (`reports.retention`). SLA targets
for the SOC report default to acknowledge/resolve within 15 min/4 h
(critical), 1 h/24 h (high), 4 h/72 h (medium) and 24 h/7 days (low) and can
be overridden with the `reports.sla` setting, for example
`{"critical":{"ackMinutes":10,"resolveHours":2}}`. Links in delivered reports
use `SYMBIOTE_PUBLIC_URL` when it is set.

Generating, scheduling, deleting and delivering reports are recorded in the
audit trail (`report.generate`, `report.schedule.*`, `report.deliver`,
`report.delete`, `report.retention`). Downloads are served with a sandboxing
Content-Security-Policy. Over MCP, `generate_report` builds a report through
the running daemon and returns its headline, key figures and links, and
`list_reports` lists the history and schedules.

## SIEM and notifications

The **Integrations** page sends what Symbiote sees to the tools a SOC already
runs. Every destination has a kind, the streams it receives, filters, and
delivery settings. Admins manage them; secrets (tokens, routing keys,
passwords, and webhook URLs that embed a token) are encrypted at rest and
never returned by the API.

| Group | Kinds |
| --- | --- |
| Chat and paging | Slack (incoming webhook, Block Kit), Microsoft Teams (Workflows webhook, Adaptive Card 1.4), Discord (embed), Telegram (Bot API), email (SMTP with STARTTLS, implicit TLS or plain to a local relay; HTML and text, attachments for reports), PagerDuty Events v2, Opsgenie, signed generic webhook |
| SIEM | Splunk HEC, Elasticsearch / OpenSearch `_bulk`, syslog RFC 5424 over UDP, TCP or TLS with CEF, LEEF 2.0 or JSON bodies, Graylog GELF (HTTP, UDP, TCP), Microsoft Sentinel / Azure Monitor Logs Ingestion API, HTTP JSON lines |
| Ticketing | Jira, ServiceNow, TheHive (alerts only) |
| Enrichment | VirusTotal, AbuseIPDB (on demand from IP lookups) |

**Streams.** Each destination picks any of: `alerts` (created, and resolved
when an analyst resolves or marks a false positive; updates optional),
`incidents` (created, updated, resolved), `host` (host and VPS detections),
`audit` (every audit log entry), and `requests` (proxy request events; only
flagged or blocked ones unless you turn that off). Chat and paging kinds
default to `alerts`, SIEM kinds to `alerts`, `incidents` and `host`.

**Routing.** Per destination: minimum severity, rule include/exclude lists
(`host.*` style prefixes), category include/exclude, whether to send resolves
and updates. Chat and email destinations also have a digest window (many
alerts become one message every N seconds), a per-minute rate limit (excess
goes into the digest instead of being dropped) and optional quiet hours with
a UTC offset; during quiet hours only alerts at or above the bypass severity
go out immediately and the rest arrive as one digest when quiet hours end.

**PagerDuty and Opsgenie.** The alert id is the PagerDuty `dedup_key` and the
Opsgenie `alias`. When the alert is resolved in Symbiote, a `resolve` event
(PagerDuty) or a close call (Opsgenie) is sent with the same key. The
**Send test** button triggers and immediately resolves a test incident.

**Reliability.** Each destination has its own worker and a bounded queue of
1000 events. SIEM kinds batch (default 100 events or 5 seconds, both
configurable). Failed deliveries retry after 2, 8 and 30 seconds when the
error is retryable (timeouts, 5xx, 408, 429). After 5 failed deliveries in a
row the circuit opens and the worker backs off for 30 seconds, doubling up to
10 minutes, while events wait in the queue; events that cannot be queued or
that fail every retry are counted as dead letters. The page shows queue depth,
delivered and dead-letter counts, circuit state, and a delivery log of the
last 200 attempts per destination; **Retry now** closes an open circuit.
All outbound HTTP goes through the SSRF-safe client (private, loopback,
link-local and metadata addresses are refused, the resolved address is
pinned, redirects are not followed). Syslog, GELF and SMTP targets get the
same address check. Tick **Allow private network** per destination for
on-prem SIEMs and internal relays.

**Links.** Set the dashboard URL under **Formats & fields** and chat cards,
emails and PagerDuty events link back to the console.

### Common schema

Every event becomes one record, serialized as ECS 8.11 JSON (Splunk HEC
`event`, Elasticsearch documents, JSON lines, the `record` field of webhooks),
CEF or LEEF (syslog), GELF additional fields (`_` plus the flattened ECS
name), or flat columns (Sentinel). Paths drop the query string; messages mask
credentials in URLs and the values of `password`, `token`, `api_key`,
`session` and similar query parameters.

| ECS field | CEF | LEEF 2.0 | Sentinel column | Meaning |
| --- | --- | --- | --- | --- |
| `@timestamp` | `rt` (epoch ms) | `devTime` | `TimeGenerated` | When it happened |
| `event.id` | `externalId` | `externalId` | `EventId` | Alert, incident, audit or request id |
| `event.action` | `act` | `action` | `Action` | `alert.created`, `alert.resolved`, `incident.updated`, `audit.recorded`, `request.blocked` ... |
| `event.dataset` | `cs4` (stream) | `stream` | `Stream` | `symbiote.alerts`, `.incidents`, `.host`, `.audit`, `.requests` |
| `event.severity` | header severity | `sev` | `SeverityNumber` | 1 info, 3 low, 5 medium, 8 high, 10 critical |
| `log.level` | | `severity` | `Severity` | `info` to `critical` |
| `symbiote.title` | header name | `title` | `Title` | Short title |
| `message` | `msg` | `msg` | `Message` | Redacted description |
| `rule.name` | header signature id, `cs1` | header event id, `rule` | `Rule` | Detection rule |
| `rule.category` | `cat` | `cat` | `Category` | `waf`, `behavior`, `host`, `auth` ... |
| `threat.tactic.name` | `cs2` | `mitreTactics` | `MitreTactics` | MITRE ATT&CK tactics |
| `threat.technique.id` | `cs3` | `mitreTechniques` | `MitreTechniques` | MITRE ATT&CK technique ids |
| `source.ip` | `src` | `src` | `SourceIp` | Client address |
| `source.geo.country_iso_code` | `cs6` | `srcCountry` | `Country` | From the bundled IP database |
| `source.as.organization.name` | | `srcOrg` | `AsOrg` | Network owner |
| `service.name` | `dvchost` | `service` | `Service` | Protected service |
| `http.request.method` | `requestMethod` | `method` | `HttpMethod` | Request summary |
| `url.path` | `request` | `url` | `UrlPath` | Path without query |
| `http.response.status_code` | `cn2` | `status` | `HttpStatus` | Response status |
| `user_agent.original` | `requestClientApplication` | `userAgent` | `UserAgent` | Clipped to 300 characters |
| `event.outcome` | `outcome` (`blocked`/`allowed`) | `outcome` | `Outcome` | `failure` when blocked |
| `event.risk_score` | `cn1` | `riskScore` | `RiskScore` | 0 to 100 |
| `user.name` | `suser` | `usrName` | `Actor` | Audit actor or incident assignee |
| `symbiote.status` | `cs5` | `alertStatus` | `Status` | Alert or incident status |

CEF escapes `\` and `|` in the header and `\`, `=`, CR and LF in extension
values. LEEF uses `^` as the delimiter (declared in the header) and escapes it
as `\^`. Syslog messages are RFC 5424 with structured data
`[symbiote@32473 stream=".." severity=".." id=".." rule=".."]`, octet-counted
framing on TCP and TLS (newline framing is selectable), one datagram per
event on UDP (clipped to 8 KiB), facility 10 (authpriv) by default.

**Splunk HEC** posts batched events to `/services/collector/event` with
`sourcetype` `symbiote:<stream>` (or your own) and an optional index.
**Elasticsearch** posts `create` actions to `<url>/_bulk` (works with data
streams; default `logs-symbiote-default`), authenticating with `ApiKey ...`,
`user:password` (Basic) or a bare API key, and reports rejected documents.
**Sentinel** needs a data collection endpoint, a DCR with a stream (default
`Custom-SymbioteEvents_CL`) whose columns match the Sentinel names above
(`Ecs` holds the full ECS record as dynamic), and an app registration with the
Monitoring Metrics Publisher role on the DCR; Symbiote gets a token with the
client-credentials flow and posts to the Logs Ingestion API
(`api-version=2023-01-01`).

Not done: syslog over TLS with a private CA or client certificates (TLS uses
the public web PKI roots), GELF chunking for UDP messages over 8 KiB,
Sentinel through the legacy HTTP Data Collector API.

## Response playbooks

The **Playbooks** page (after Incidents in the sidebar) automates the response
to what Symbiote detects, without writing code. A playbook is a trigger, some
optional conditions, and a list of steps that run in order.

**Triggers**: alert created or updated (filter by severity, rule, category,
MITRE technique, source, IP or CIDR, service, or any text), incident created,
updated or changed status, behavior detection, honeypot or arcade engagement,
host detection, threat intel match, a schedule (cron), or a manual run on an
alert or incident an analyst picks.

**Steps**: block an IP (with an expiry), unblock or exempt it, rotate the
honeypot bait, set an alert's status, assignee, tags or note, create or update
an incident, escalate, send to a notification destination, call a webhook, ask
the AI to investigate (the result is saved on the alert or incident), enrich an
IP with geo and reputation data, find related alerts or incidents, wait for a
human approval, wait for a delay, and stop. An **If / else** step branches on
any value. Text fields accept variables such as `{{alert.ip}}`,
`{{alert.severity|upper}}` or `{{steps.enrich.country}}`; the editor lists every
variable available at that point and inserts it with a click. Variables are
plain text substitution: a value that itself looks like `{{...}}` is never
evaluated again, and a missing variable becomes empty and is reported by the
validator.

Six templates are ready to clone from the **Templates** tab: block brute force
sources for 24 hours, page on critical alerts, trap players (AI agents in the
arcade: notify and keep watching), honeytoken used (block, incident and AI
summary), Sigma critical (incident and notify), and a daily digest of open
incidents.

**Safety**

- **Dry run** shows what each step would do against a real alert or incident:
  nothing is blocked, sent, written or changed.
- Blocks never apply to loopback, allowlisted, or private and internal
  addresses unless the step explicitly allows private addresses. Blocks expire
  on their own and are lifted only if the playbook added them.
- Each playbook runs at most once per alert or incident per version (enable
  **Run again every time the same alert changes** to change that), at most
  `maxRunsPerHour` times an hour (default 60), and never on alerts or incidents
  that it or a chain of playbooks it set off just changed, so playbooks cannot
  loop.
- Steps time out (30 s by default, 120 s for AI), network steps retry with
  backoff, and webhooks use the same SSRF-safe client as the integrations.
  Webhook tokens are encrypted at rest and masked in the API.
- Runs execute in a bounded worker pool (`SYMBIOTE_PLAYBOOK_WORKERS`, default
  8). Runs waiting for approval or a delay survive a restart; runs interrupted
  mid-step are marked failed.

**Approvals**: an approval step pauses the run and shows it in the
**Approvals** tab, with a badge on the sidebar entry. An analyst approves or
rejects it with a comment; if nobody decides before the timeout it is treated
as rejected or approved, as configured.

Every save is a new version; the editor shows each version's diff and can
restore any of them, and every run records the version it used. Runs keep a
redacted log of each step's input and output (30 days by default,
`retentionDays`). Creating, editing, enabling, running, approving and every
side effect are written to the audit trail. Admins edit playbooks; set
`editRole` to `analyst` under `/api/playbooks/settings` to let analysts edit
too. Analysts can run, dry-run, cancel and approve.

Over MCP, `list_playbooks`, `list_playbook_runs` and `run_playbook` (with
`dry_run`) give agents the same view.

## Detections: Sigma and threat intel

The **Detections** page (after MITRE ATT&CK in the sidebar) has two tabs: Sigma
rules and threat intel. Both run inside the proxy, next to the request
inspection, and raise alerts through the normal alert queue. Sigma alerts use
the rule `sigma.<rule id>`, threat intel alerts use `intel.ioc_ip`,
`intel.ioc_domain`, `intel.ioc_url` or `intel.ioc_hash`. Both carry the MITRE
tactics and techniques from the rule's `attack.*` tags. Each rule and each feed
has an action: **alert**, **block** (403 at the proxy), or **log** (count the
hit, no alert).

### Sigma rules

Symbiote compiles [Sigma](https://sigmahq.io) rules into its own matcher:
Aho-Corasick for substring lists, hash sets for exact values, and size-limited
Rust regexes. The full condition grammar is supported (`and`, `or`, `not`,
parentheses, `1 of selection*`, `all of them`), as are keyword lists, lists of
maps, `null` values, `*` and `?` wildcards with `\` escapes, and the modifiers
`contains`, `startswith`, `endswith`, `all`, `re` (with `i`, `m`, `s`),
`base64`, `base64offset`, `wide`/`utf16le`/`utf16be`/`utf16`, `windash`,
`cidr`, `lt`, `lte`, `gt`, `gte`, `exists`, `cased` and `fieldref`.
Aggregations (`| count()`), `near`, `timeframe`, correlation rules and regexes
with look-around or backreferences are skipped with a reason.

| Logsource | Fed from | Fields |
| --- | --- | --- |
| `category: webserver`, or `product: apache` / `nginx` | Every proxied request | `c-ip`, `cs-method`, `c-uri`/`cs-uri-query` (path and query), `cs-uri-stem`, `c-uri-query`, `cs-user-agent`, `cs-referer`, `cs-host`, `cs-cookie`, `cs-body`, `cs-content-type`, `cs-headers`, `cs-bytes`, `s-sitename`, and `sc-status` |
| `product: linux`, `service: auth` or `sshd` | New lines in the host auth log (`/var/log/auth.log`, `/var/log/secure`) | `message`, `user`, `src_ip`, `auth_result`, `method`, `process`, `host` |
| `product: symbiote` | Symbiote's own alerts and behavior anomalies | `event_type`, `rule`, `severity`, `src_ip`, `path`, `method`, `service`, `message`, `user_agent`, `anomaly`, `threat_level`, `risk_score`, `title` |

The editor's **Fields** panel lists every field with its aliases. Keyword
rules (a plain list under a selection) search an access-log style line, so
community webserver rules work unchanged. Rules that use `sc-status` run after
the upstream answers; Symbiote buffers the response, so a block still withholds
it.

Rules come from three places:

- **Built-in**: 35 rules written for Symbiote (scanners, SQL injection,
  traversal, Log4Shell, Spring4Shell, Shellshock, SSRF to cloud metadata, web
  shells, template injection, XXE, deserialization, SSH invalid users, root
  logins, sudo failures, honeypot and arcade hits). They can be turned off or
  given another action but not edited; **Duplicate as custom** copies one.
- **Custom**: paste or write a rule (several documents separated by `---`
  are fine). Errors are shown as you type with their line and column, and
  **Test on last 24h** replays the stored requests, alerts and recent auth log
  lines and reports how many the rule would have matched.
- **SigmaHQ**: an admin can import the community webserver and Linux auth rules.
  Symbiote downloads the pinned release `r2026-07-01` (`sigma_all_rules.zip`,
  SHA-256 `5725c91b5813587ad6a4b0b8e0233fa44348b1595f818d8b7fd39d6033385085`)
  into the data directory, refuses it on a hash mismatch, and imports the rules
  whose logsource and fields Symbiote can supply (85 of 3,302 in this release).
  The rest are reported by reason. The rules are not shipped with Symbiote.

SigmaHQ rules are published under the
[Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License),
which requires attribution. Symbiote keeps each rule's `author`, `references`
and `id`, shows them in the editor, and the import requires accepting the
license terms. If you redistribute alerts or reports that include these rules,
credit the rule authors and SigmaHQ.

Overhead with 200 rules and 50,000 indicators loaded, measured over 5,000
mixed requests in a release build: p50 39 µs, p99 67 µs per request (the
`sigma_and_ioc_latency_with_200_rules` test). The **Proxy overhead** tile shows
the live figure.

### Threat intel feeds

Indicators are stored with their type (`ip`, `cidr`, `domain`, `url`,
`sha256`, `sha1`, `md5`, `ja3`, `email`), source, confidence, first and last
seen, expiry and tags. The proxy checks:

- the client IP, and the `X-Forwarded-For` chain when `TRUST_PROXY` is on;
- the `Host` and `Referer` domains, including parent domains (`a.b.evil.example`
  matches `evil.example`);
- the request URL and the `Referer` URL, normalized (scheme, default port,
  fragment and credentials removed);
- the SHA-256 of each file in a multipart upload.

| Feed | Key | Notes |
| --- | --- | --- |
| abuse.ch Feodo Tracker | none | Botnet C2 IP blocklist, CC0 |
| abuse.ch URLhaus | none | Recent malware URLs (CSV), CC0 |
| abuse.ch ThreatFox | Auth-Key | IOCs from the last 1 to 7 days, CC0 |
| AlienVault OTX | `X-OTX-API-KEY` | Subscribed pulses, paged, incremental by `modified_since` |
| MISP | API key | `restSearch` for attributes with `to_ids`, incremental by timestamp |
| STIX 2.1 / TAXII 2.1 | optional (token or `user:password`) | Discover collections, then page with `next` and resume with `added_after` |
| CSV / TXT | optional | Any list, with a column number or header name, delimiter and indicator type |

Feeds refresh on their schedule (15 minutes to 1 day) and on **Refresh**. Each
download sends `If-None-Match` and `If-Modified-Since`, is capped in size (32
MiB by default), can be pinned to a SHA-256, and goes through the same
private-address guard as the SIEM destinations: a feed on an internal address
needs **Allow private network**. Keys are encrypted at rest. The status table
shows the last run, the last success, the error, bytes fetched and indicators
by type. Manual indicators can be added, searched and expired on the same tab,
and the **IP check** on the Global Traffic page lists any feed that has the IP.

Respect each provider's terms. abuse.ch data is CC0; OTX, MISP and TAXII
content is licensed by whoever runs the server.

Over MCP, `list_sigma_rules`, `test_sigma_rule`, `lookup_ioc` and `add_ioc`
give agents the same view.

## MCP server

The `symbiote mcp` command runs an MCP server over stdio. It supports
protocol versions `2025-06-18`, `2025-03-26`, and `2024-11-05`. The web
console's **Symbiote AI** page shows ready-to-paste configuration and can test
the connection.

Always pass an absolute `DATA_DIR`. MCP clients start the server from
their own working directory, and the server must open the same database as
the running `symbiote run`.

**Claude Code**

```bash
claude mcp add symbiote \
  -e DATA_DIR=/home/you/.local/share/symbiote \
  -e SYMBIOTE_MCP_TOKEN=<token> \
  -- /usr/local/bin/symbiote mcp
```

**Cursor** (`.cursor/mcp.json`) and **Claude Desktop** (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "symbiote": {
      "command": "/usr/local/bin/symbiote",
      "args": ["mcp"],
      "env": {
        "DATA_DIR": "/home/you/.local/share/symbiote",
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
| `generate_report` | any write capability | Build an executive, SOC operations, MITRE ATT&CK or compliance report now (needs the daemon) and return its headline, key figures and HTML/PDF/CSV links; optionally deliver it |
| `list_reports` | `read_monitor` | Generated reports with headline, key figures and links, plus report schedules |
| `list_destinations` | `manage_users` | Alert and SIEM destinations with their streams, filters, last delivery and dead-letter count |
| `test_destination` | `manage_users` | Send a test alert to a destination through the daemon (PagerDuty and Opsgenie trigger, then resolve) and report the result |
| `list_playbooks` | `read_monitor` | Response playbooks with trigger, steps, on/off state, version and last run, plus pending approvals |
| `list_playbook_runs` | `read_monitor` | Recent playbook runs with status and a summary of each step, filtered by playbook, status, alert or incident |
| `run_playbook` | any write capability | Run a playbook on an alert or incident through the daemon, or dry-run it to see what each step would do |
| `list_sigma_rules` | `read_monitor` | Sigma rules with source, level, action, hits and MITRE techniques, filtered by text or enabled state |
| `test_sigma_rule` | `read_monitor` | Validate a Sigma rule (or a stored one by id) and replay it against the last hours of requests and alerts |
| `lookup_ioc` | `read_monitor` | Check an IP, domain, URL, hash or email against every threat intel feed and manual indicator |
| `add_ioc` | `attach_service` | Add a manual indicator with confidence, tags and expiry; the proxy blocks it on the next sync |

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
- It runs in an empty working folder under `<data_dir>/ai/agents/<id>/work`. The MCP
  config with its token sits one level up, readable only by the Symbiote user.
- Its environment is rebuilt from scratch: `PATH`, `HOME`, `USER`, locale,
  the account folder and the provider's own key if you set one. Database
  passwords, `JWT_SECRET`, other tokens and other providers' keys are
  not passed on.
- A timeout kills the whole process group, output is capped at 4 MB, and the
  number of agent turns is limited.

**Which account.** By default the CLI uses the account it is signed in to.
Point **Account folder** at another `CLAUDE_CONFIG_DIR` or `CODEX_HOME` (for
Gemini CLI, another home folder) to use a different signed-in account, or
paste an API key to bill a key instead. The **Test** button only runs
`--version`, so checking a CLI never spends tokens.

Symbiote starts the agent with its own `symbiote mcp` binary, so nothing else
needs to be installed besides the agent CLI.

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

### Roles, custom roles and tokens

**Team** (admins only) lists every account with its role, how it signs in
(password, a linked SSO identity, break-glass), whether two-factor
authentication is on, its last sign-in and how many tokens it has. Pick a role
straight from the list.

- **Roles**: `admin`, `analyst` and `viewer` are built in. A custom role is a
  named capability set stored in the database; editing it updates every member
  at once. Symbiote refuses a change that would leave no active admin.
- **API tokens**: tokens work as `Authorization: Bearer <token>` for the HTTP
  API and as the MCP token. Each has a name, optional scopes (a subset of the
  owner's capabilities), an optional expiry, and a last-used time. Tokens are
  stored only as SHA-256 hashes and shown once. Revoking one takes effect on the
  next request. Users manage their own tokens under **Settings > Account
  security**; admins can issue and revoke tokens for anyone. Rotating an AI
  agent identity token revokes the old one.

### Two-factor authentication

Local password accounts can turn on TOTP (RFC 6238, 30-second SHA-1 codes,
which work with any authenticator app) under **Settings > Account security**.
Symbiote shows a QR code and ten one-time recovery codes. The TOTP secret is
encrypted at rest and recovery codes are stored as keyed hashes. A code cannot
be used twice. In **Team > Security policy** an admin can require two-factor
authentication for chosen roles. Users in those roles without it enrol in the
sign-in form at their next login. Admins can reset a user's 2FA.

## Single sign-on

Symbiote signs users in with any OpenID Connect provider using the
authorization code flow with PKCE (S256), `state` bound to a browser cookie,
and `nonce`. Add providers in **Team > Single sign-on**. The presets are Google,
Microsoft Entra ID, Okta, Keycloak, Authentik and generic. Register the redirect
URI shown there, usually `https://<console>/api/auth/sso/callback`, with the
provider. Each enabled provider appears as a **Sign in with ...** button on the
login page.

| Setting | Meaning |
| --- | --- |
| Issuer URL | Discovery is read from `<issuer>/.well-known/openid-configuration`; its `issuer` must match exactly |
| Client ID / secret | The secret is sealed with the data-directory master key. Leave it empty for a public PKCE client |
| Groups claim | Claim holding groups or roles, such as `groups` or `realm_access.roles` (dot paths work) |
| Role rules | Group or claim value mapped to `admin`, `analyst`, `viewer` or a custom role. The highest match wins; otherwise the default role applies (`viewer` unless changed) |
| Allowed email domains | Only these domains may sign in (empty means any) |
| Create accounts on first sign-in | Just-in-time provisioning with the mapped role |
| Link existing accounts by verified email | Attach the identity to an existing local account with the same verified email |
| Require email_verified | Reject identities whose email the provider does not mark as verified (off by default for Entra ID, which omits the claim) |
| Update role from claims | Re-map the role of SSO-provisioned accounts at every sign-in |
| Extra endpoint hosts | Hosts besides the issuer that may serve the token, key or userinfo endpoints (preset for Google) |

How ID tokens are validated: the signature is checked against the provider's
JWKS (cached for an hour; an unknown `kid` triggers a re-fetch at most every 30
seconds, so key rotation works). Only `RS256`, `ES256` and `PS256` are accepted.
`none` and HMAC algorithms are rejected, and the key type must match the
algorithm. Symbiote checks `iss`, `aud` (plus `azp` when there are several
audiences), `exp`, `nbf` and `iat` with 2 minutes of clock skew, and `nonce`.
Outbound calls go only to the configured issuer (and its extra hosts) with
5 s connect and 10 s total timeouts, no redirects, and a 1 MiB response limit.
Identity providers on private networks work.

**SSO-only mode** (Team > Security policy) hides the password form and rejects
password sign-in for everyone except the listed break-glass admin emails. A
break-glass admin keeps password sign-in and their 2FA, so you can still get in
when the identity provider is down. Signing out also signs out at the identity
provider when its discovery document advertises `end_session_endpoint`.
Every SSO sign-in, failure (with the reason), provider change, role change,
token and 2FA event is written to the audit trail. Behind a reverse proxy, set
**Public console URL** so the redirect URI uses the public address.

## Configuration

### Core

Symbiote reads one TOML file: `SYMBIOTE_CONFIG` if set, otherwise
`./symbiote.toml`, `./rust/symbiote.toml`, or `symbiote.toml` in the user
configuration folder (`~/.config/symbiote`, `~/Library/Application
Support/symbiote` or `%APPDATA%\Symbiote`; `SYMBIOTE_CONFIG_DIR` overrides it),
which is where `symbiote setup` writes it. Environment variables override the
file. See [`symbiote.example.toml`](symbiote.example.toml).

| Key | Environment | Default | Description |
| --- | --- | --- | --- |
| `console_port` | `SYMBIOTE_PORT` (or `PORT`) | `3001` | Dashboard and API |
| `proxy_port` | `PROXY_PORT` | `8080` | Reverse proxy |
| `host` | `HOST` | | Bind address for both the console and the proxy |
| `console_host` | `CONSOLE_HOST` | `127.0.0.1` | Console bind address. Set `0.0.0.0` to open the dashboard to other machines |
| `proxy_host` | `PROXY_HOST` | `0.0.0.0` | Proxy bind address |
| `data_dir` | `DATA_DIR` | `~/.local/share/symbiote` | Database, keys, and intelligence cache (`./data` is kept when it already holds a database) |
| | `SYMBIOTE_WEB_DIR` | embedded | Serve the dashboard from this folder instead of the copy built into the binary |
| | `SESSION_TTL_HOURS` | `168` | Dashboard session lifetime |
| | `API_RATE_LIMIT_MAX`, `API_RATE_LIMIT_WINDOW_MIN` | `1200`, `15` | Dashboard API requests per IP per window (`0` disables; event streams are not counted) |
| | `AUTH_RATE_LIMIT_MAX` | `30` | Sign-in attempts per IP per 15 minutes |
| | `ALLOWED_ORIGINS` | | Extra comma-separated origins allowed to make state-changing requests |
| | `SYMBIOTE_ACCESS_KEY_FILE` | `<data_dir>/.access-key.json` | Where `symbiote key` stores the one-time sign-in link |
| `block_threshold` | `BLOCK_RISK_THRESHOLD` | `40` | Risk score that blocks a request |
| `alert_threshold` | `SYMBIOTE_ALERT_THRESHOLD` | `40` | Risk score that raises an alert |
| `rate_limit_per_window` | `RATE_LIMIT` | `120` | Requests per IP per window (`0` disables) |
| `rate_limit_window_ms` | | `60000` | Rate-limit window |
| `body_limit_bytes` | | `1048576` | Maximum request body |
| `event_retention_days` | `EVENT_RETENTION_DAYS` | `14` | Event retention |
| `production` | `SYMBIOTE_ENV=production` | `false` | Strict secrets and HSTS (`JWT_SECRET` becomes required) |
| `jwt_secret` | `JWT_SECRET` | generated in `<data_dir>/.jwt-secret` | Session and token signing key, at least 32 characters |
| `trust_proxy` | `TRUST_PROXY` | `false` | Read the client IP from `X-Forwarded-For` |
| `ai_route_prefixes` | | `["/v1/chat", "/api/ai"]` | Routes checked for prompt injection |
| | `UPSTREAM_URL`, `SERVICE_NAME` | | Backend to proxy |
| `ingest_key` | `SYMBIOTE_INGEST_KEY` | | Key for `/api/v1/events` |
| `services`, `watch_repos` | | | Backends to proxy and repositories to watch (see the example file) |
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

### Other environment variables

| Variable | Default | Description |
| --- | --- | --- |
| `SYMBIOTE_PUBLIC_URL` | `http://<console_host>:<console_port>` | Base URL printed in `symbiote key` links |
| `ACCESS_KEY_RATE_LIMIT_MAX` | `10` | One-time link attempts per IP per 15 minutes |
| `RUST_LOG` | `symbioted=info,symbiote=info` | Log filter (logs go to stderr) |
| `SYMBIOTE_CRS`, `SYMBIOTE_CRS_DIR`, `SYMBIOTE_CRS_PARANOIA`, `SYMBIOTE_CRS_EXCLUDE` | on, downloaded, `1`, `920350` | OWASP Core Rule Set: `off` disables it; a local rules folder; paranoia level 1 to 4; rule IDs to skip |
| `SYMBIOTE_CROWDSEC_URL`, `SYMBIOTE_CROWDSEC_KEY`, `SYMBIOTE_CROWDSEC_POLL_SECS` | , , `30` | CrowdSec LAPI address, bouncer key and poll interval |
| `SYMBIOTE_GITLEAKS`, `SYMBIOTE_NUCLEI` | found on `PATH` | Paths to the scanner binaries |
| `SYMBIOTE_NUCLEI_INTERVAL_HOURS`, `SYMBIOTE_NUCLEI_SEVERITY`, `SYMBIOTE_NUCLEI_RATE` | `24`, `low,medium,high,critical`, `100` | Scheduled self-scan (`0` disables), severities, requests per second |
| `SYMBIOTE_BEHAVIOR_BLOCK` | off | Block requests whose behavioral risk reaches `BLOCK_RISK_THRESHOLD` (default `70` for this check) |
| `SYMBIOTE_BEHAVIOR_USER_HEADER` | | Request header that names the signed-in user of your backend, for per-user profiles |
| `SYMBIOTE_BEHAVIOR_PROFILES`, `PROFILE_TTL_MS` | `5000`, 7 days | Behavioral profiles kept in memory, and how long an idle profile is kept |
| `SIGMA_THRESHOLD`, `RISK_DECAY`, `MAX_FAILED_ATTEMPTS` | `2.5`, `0.95`, `5` | Behavioral anomaly threshold (standard deviations), risk decay per event, failed logins before brute force |
| `MONITOR_POLL_MS` | `10000` | Default poll interval for monitored data sources |
| `AI_TIMEOUT_MS` | `120000` | Timeout for AI provider requests |
| `AI_LIVE_LOGS` | on | `false` turns off live AI analysis of suspicious requests by default |
| `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `GROK_API_KEY`, `CUSTOM_AI_API_KEY` (+ `*_MODEL`, `CUSTOM_AI_BASE_URL`), `OLLAMA_ENABLED`, `OLLAMA_MODEL`, `OLLAMA_BASE_URL` | | Seed AI providers on first start when none are configured |
| `SYMBIOTE_MCP_TOKEN` | | Default bearer token for `symbiote mcp` |
| `SYMBIOTE_NODE_SERVER`, `SYMBIOTE_NODE_TOKEN` | | Defaults for `symbiote node --server` and `--token` |
| `SYMBIOTE_AI_API_KEY`, `SYMBIOTE_ADMIN_PASSWORD` | | API key and administrator password for `symbiote setup`, kept out of the process list |
| `SYMBIOTE_PLAIN`, `SYMBIOTE_NO_MOTION`, `SYMBIOTE_COLOR`, `NO_COLOR` | | Wizard display: plain prompts, no animation, `256` or `none` colours |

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
| `GET` | `/api/alerts` | `read_monitor`. Bearer callers (MCP tokens, scripts, the CLI) get the raw alert array as before; dashboard sessions, and bearer callers that add `?view=soc`, get `{success, items, total}` with `limit`, `offset`, `status`, `severity`, `q`, `ip`, `since`, `until` filters |
| `POST` | `/api/alerts/{id}/status` | any capability beyond `read_monitor` (`open`, `acknowledged`, `resolved`) |
| `GET` | `/api/alerts/stats`, `/api/alerts/{id}` | signed in |
| `POST`, `PATCH` | `/api/alerts/{id}/acknowledge`, `/api/alerts/{id}/resolve` (`{notes, falsePositive}`), `/api/alerts/{id}` (`{status, assignedTo, resolutionNotes}`) | analyst |
| `GET`, `DELETE` | `/api/suppressions`, `/api/suppressions/{id}` | signed in, analyst |
| `GET`, `POST` | `/api/incidents`, `/api/incidents/stats` | signed in, analyst |
| `GET`, `PATCH` | `/api/incidents/{id}`; `POST /api/incidents/{id}/alerts` | signed in, analyst |
| `GET`, `POST`, `PUT`, `DELETE` | `/api/playbooks`, `/api/playbooks/{id}`, `/api/playbooks/{id}/enable`, `/api/playbooks/{id}/versions`, `/api/playbooks/templates/{key}/clone`, `/api/playbooks/settings` | signed in; editing needs admin (or analyst when `editRole` is `analyst`) |
| `GET`, `POST` | `/api/playbooks/catalog`, `/api/playbooks/validate`, `/api/playbooks/dry-run`, `/api/playbooks/{id}/run`, `/api/playbooks/runs`, `/api/playbooks/runs/{id}/cancel`, `/api/playbooks/approvals`, `/api/playbooks/approvals/{id}` | signed in; running, cancelling and approving need analyst |
| `GET` | `/api/soc/overview`, `/api/soc/overview/stream` (SSE), `/api/soc/command-center`, `/api/soc/feed` (SSE) | signed in |
| `POST`, `GET` | `/api/hunt/query`, `/api/hunt/iocs` | analyst, signed in |
| `GET` | `/api/policies` | admin |
| `GET` | `/api/audit` | signed in |
| `GET`, `PUT` | `/api/prefs/layout` | signed in (per user) |
| `POST` | `/api/lab/fire` | analyst |
| `GET` | `/api/version`, `/arcade-play/{game}` | signed in |
| `GET`, `POST` | `/api/mcp/info`, `/api/mcp/test` | analyst, admin |
| `POST` | `/api/scans` | `scan` |
| `GET` | `/api/findings` | `read_monitor` |
| `POST` | `/api/patches/{id}/apply`, `/api/patches/{id}/reject` | `approve_patch` |
| `GET`, `POST` | `/api/investigations` | `read_monitor`, `investigate` |
| `GET`, `POST` | `/api/users` | `manage_users` |
| `POST` | `/api/users/{email}/capabilities` | admin (`manage_users`) |
| `POST` | `/api/mcp-tokens` | `manage_users` (the token's user must hold `use_mcp`) |
| `GET` | `/api/auth/sso/providers`, `/api/auth/sso/{id}/start`, `/api/auth/sso/callback` | none (login page and OIDC redirect) |
| `GET`, `POST`, `PUT`, `DELETE` | `/api/sso/providers`, `/api/sso/providers/{id}`, `POST /api/sso/providers/{id}/test`, `GET /api/sso/presets` | admin |
| `GET`, `PUT` | `/api/auth/policy` (SSO-only, break-glass emails, roles that require 2FA, public URL) | admin |
| `GET`, `POST` | `/api/auth/mfa`, `/api/auth/mfa/enroll`, `/confirm`, `/recovery-codes`, `/disable` | signed in (browser session) |
| `GET` | `/api/access/overview` | admin |
| `GET`, `POST`, `PUT`, `DELETE` | `/api/access/roles`, `/api/access/roles/{id}`, `PUT /api/access/users/{id}/role`, `DELETE /api/access/users/{id}/mfa`, `DELETE /api/access/users/{id}/sso` | admin (listing roles: signed in) |
| `GET`, `POST`, `DELETE` | `/api/access/tokens`, `/api/access/tokens/{id}` | signed in for your own tokens, admin for others (`?all=true`) |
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
| `GET` | `/api/reports` (`?kind&limit&offset`), `/api/reports/kinds`, `/api/reports/{id}`, `/api/reports/{id}/{html\|pdf\|csv:<table>}` (`?inline=1`) | signed in |
| `POST` | `/api/reports/generate` (`{kind, days \| from+to, timezone, formats, destinations}`), `/api/reports/{id}/deliver` | analyst |
| `DELETE` | `/api/reports/{id}` | analyst |
| `GET`, `POST` | `/api/reports/schedules`; `GET`, `PUT`, `PATCH`, `DELETE` `/api/reports/schedules/{id}`; `POST /api/reports/schedules/{id}/run` | signed in, analyst |
| `GET` | `/api/reports/destinations` | signed in |
| `GET`, `PUT` | `/api/reports/settings` (`{retentionDays, maxReports}`) | signed in, admin |
| `GET` | `/api/integrations/catalog`, `/api/integrations/schema`, `/api/integrations/health` | admin |
| `GET`, `POST` | `/api/integrations/webhooks` (`{kind, name, url, secret, config, streams, routing, allowPrivate}`) | admin |
| `GET`, `PATCH`, `DELETE` | `/api/integrations/webhooks/{id}` | admin |
| `POST` | `/api/integrations/webhooks/{id}/test` (`{severity}`), `/api/integrations/webhooks/{id}/reset` | admin |
| `GET` | `/api/integrations/webhooks/{id}/deliveries`, `/api/integrations/webhooks/{id}/signing-secret` | admin |
| `GET`, `PUT` | `/api/integrations/settings` (`{baseUrl}`) | admin |

## Development

```text
rust/                 Cargo workspace
  symbioted/          the symbiote binary: dashboard and API, proxy, CLI, background jobs
  crates/             core, store, intel, dbguard, cve, ai, mcp, host, behavior
public/               dashboard front end (no build step), embedded by symbioted/build.rs
install.sh            installer for Linux and macOS
install.ps1           installer for Windows
```

Run the dashboard from the working tree so a browser reload picks up front-end
edits without a rebuild:

```bash
SYMBIOTE_WEB_DIR=public cargo run --manifest-path rust/Cargo.toml -p symbioted -- run
```

```bash
cargo build --manifest-path rust/Cargo.toml -p symbioted   # debug build in rust/target/debug/symbiote
cargo test --manifest-path rust/Cargo.toml --workspace     # the whole test suite
cargo run --manifest-path rust/Cargo.toml -p symbioted -- mcp   # the MCP server from source
```

Use a throwaway `DATA_DIR` (and `HOME`, if you run `symbiote setup`) to keep
test runs away from your real configuration. Continuous integration builds
and tests the workspace on every push and pull request.

## Security

Symbiote blocks known attack classes and alerts on anomalies. It does not
guarantee protection against novel exploits. Run it as one layer of defence
next to patching, least privilege, and monitoring of the backend itself.

Keep the following private. Their default locations in a checkout are listed in `.gitignore`:

- `<data_dir>/.jwt-secret` and `JWT_SECRET`: session signing
- `<data_dir>/.master-key`: encrypts stored API keys and secrets
- `<data_dir>/symbiote.db`: events, alerts, users, and tokens
- `symbiote.toml`, `state.json` and `.env`: local configuration and credentials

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
- Optional SigmaHQ rules from the [SigmaHQ project](https://github.com/SigmaHQ/sigma),
  downloaded at runtime and licensed under the
  [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License).
