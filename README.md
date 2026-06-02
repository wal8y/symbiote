![GhostTrace Logo](public/assets/logo-light.png)
![GhostTrace main](docs/images/logo.png)

# GhostTrace

Production-grade behavioral defense for Node.js and Express.

GhostTrace adds real-time detection, route protection, and a full SOC dashboard with zero-config defaults. Install, initialize, and protect routes in minutes.

## Installation

```bash
npm install ghosttrace
```

## Setup Guide (Step-by-step)

1) Install and add the middleware:

```bash
npm install ghosttrace
```

2) Initialize GhostTrace and start your app:

```javascript
const express = require('express');
const ghosttrace = require('ghosttrace');

const app = express();
app.use(express.json());

(async () => {
  await ghosttrace.init({ app });
  app.use('/api', ghosttrace.secure({ path: '/api', app }));
  app.listen(3000);
})();
```

3) Open the dashboard and complete setup:

```
http://localhost:3001
```

4) (Optional) Configure environment overrides in `.env`:

```env
GHOST_PORT=3001
GHOST_BLOCK_THRESHOLD=70
GHOST_RATE_LIMIT=120
GHOST_AI_PROVIDER=openai
GHOST_AI_KEY=sk-...
```

## Quick Start

```javascript
const express = require('express');
const ghosttrace = require('ghosttrace');

const app = express();
app.use(express.json());

(async () => {
  await ghosttrace.init({ app });

  // Protect your API and register routes immediately
  app.use('/api', ghosttrace.secure({ path: '/api', app }));

  app.get('/api/hello', (req, res) => {
    res.json({ message: 'Hello', dna: req.clientDNA });
  });

  app.listen(3000, () => {
    console.log('App: http://localhost:3000');
    console.log('Dashboard: http://localhost:3001');
  });
})();
```

Open the dashboard:
```
http://localhost:3001
```

## Architecture (What Runs Where)

GhostTrace runs **two Express servers**:

- **Your app server** (the app you already own).
- **GhostTrace dashboard server** (SOC UI + API) on `GHOST_PORT` (default `3001`).

When you call `ghosttrace.init({ app })`, GhostTrace:

- Bootstraps the platform database (SQLite by default).
- Starts the SOC dashboard server on `GHOST_PORT`.
- Wires behavioral security middleware into your Express app.

## Detailed Setup

### 1) Initialize the platform

```javascript
const ghosttrace = require('ghosttrace');

await ghosttrace.init({
  app, // Express app reference (optional but recommended)
  dashboardPort: 3001,
  blockThreshold: 70,
  rateLimit: 120,
  blockOnThreat: true,
});
```

### 2) Secure routes with BehavioralDNA

```javascript
app.use('/api', ghosttrace.secure({
  path: '/api',
  app,
  rateLimit: 240,
  riskThreshold: 65,
  blockOnThreat: true,
  allowlist: ['/health', '/api/status'],
  identifyUser: (req) => ({
    userId: req.user?.id,
    accountId: req.user?.accountId,
  }),
  mapActivity: (req) => ({
    activityType: req.method === 'POST' && /login/i.test(req.path) ? 'login' : 'api_call',
    deviceInfo: { fingerprint: req.headers['x-device-id'] },
  }),
  onThreat: (req, res, analysis) => {
    res.status(403).json({ blocked: true, analysis });
  },
}));
```

### 3) Monitor-only mode (no blocking)

```javascript
app.use('/public-api', ghosttrace.secure({
  path: '/public-api',
  app,
  passthrough: true,        // never block, only analyze
  explainOnBlock: false,     // disables explanation payload
}));
```

### BehavioralDNA middleware options

- `enableAnalysis` (default `true`) – run anomaly engine.
- `blockOnThreat` (default `true`) – block if risk exceeds thresholds.
- `riskBlockThreshold` (default `70`) – risk score to block (0-100).
- `anomalyBlockCount` (default `2`) – number of anomalies to trigger block.
- `rateLimitPerWindow` (default `120`) – requests per window (0 disables).
- `rateLimitWindowMs` (default `60000`) – rate limit window size.
- `explainOnBlock` (default `true`) – include AI explanation in block response.
- `passthrough` (default `false`) – analyze but never block.
- `idsEnabled` (default `true`) – enable IDS checks.
- `idsBlock` (default `false`) – allow IDS to block traffic.
- `idsBlockThreshold` (default `85`) – IDS risk score to block.
- `allowlist` – array of strings/regex to skip analysis.
- `identifyUser(req)` – return `{ userId, accountId }` for stable profiles.
- `mapActivity(req)` – return metadata for threat analysis.
- `onThreat(req, res, analysis)` – custom block handler.

## Screenshots

![Data Sources](docs/images/data-sources.png)
![AI Settings](docs/images/logo.png)
![Global Traffic](docs/images/global-traffic.png)

## Core Features

- Behavioral fingerprinting (client DNA, IP, UA, time and geo buckets)
- Multi-signal anomaly engine (signatures, stats, novelty, temporal, velocity)
- Application-level IDS (signature, endpoint, UA, geo/time heuristics)
- Threat detection + AI explanations (LLM or rule-based fallback)
- SOC dashboard: command center, alerts, incidents, hunt, audit, integrations
- MITRE ATT&CK mapping for every alert and coverage matrix
- Data source scanning + continuous monitoring (Postgres/MySQL/Mongo/Redis)
- Route monitoring and request logging (with AI analysis for risky logs)
- Geo globe visualization of request traffic
- Security policies and role-based access (admin / analyst)
- SQLite by default, optional DB persistence, encrypted secrets storage

## Detection Pipeline (Technical Details)

Every protected request is processed by this pipeline:

1. **Client DNA** is generated from request metadata (headers, IP, UA, time, geo).
2. **Anomaly engine** runs multiple detectors:
   - Signature detection (SQLi, XSS, path traversal, etc.).
   - Z-score statistical anomalies (response time, inter-arrival).
   - Novelty checks (new device, IP, location, endpoint).
   - Temporal and velocity checks (off-hours, burst patterns).
3. **IDS engine** applies stricter heuristic checks and can block immediately.
4. **Risk scoring** is updated and decays over time per profile.
5. **AI explanation** is generated if anomalies exist (fallback to rules).
6. **Alerts and incidents** are created and mapped to MITRE ATT&CK.

Risk levels are computed from anomaly severity weights and can be blocked
based on `riskBlockThreshold` or `anomalyBlockCount`. Profiles can be marked
as suspicious via `/api/threats/suspicious`.

## Dashboard Modules (What You Get)

- **Command Center**: KPIs, alert/incident stats, MITRE coverage, trend charts.
- **Alerts**: list, filter, acknowledge, resolve, false-positive tagging.
- **Incidents**: create from alerts or manually, link alerts, track status.
- **Threat Hunt**: query alerts by IP, tactic/technique, severity, status.
- **Route Monitor**: all secured routes + request log with risk scores.
- **Request Logger**: log stream + AI analysis for suspicious requests.
- **Data Sources**: connect, scan, and monitor external DBs.
- **Geo Globe**: realtime request origin visualization.
- **Integrations**: webhooks and external alert ingestion.

## Database and Persistence

GhostTrace always runs its own embedded SQLite database for platform data.

Use the **Data Sources** page to connect external databases for **monitoring only**
— GhostTrace does not store its own operational data in those external systems.

If the platform database is unavailable, GhostTrace falls back to in-memory
storage for alerts, incidents, policies, and AI configs until the DB is back.

### Data Source Monitoring (Deep Dive)

GhostTrace can scan and monitor external data stores:

- **Postgres / MySQL**: table scans + polling by timestamp column.
- **MongoDB**: collection scans + polling by timestamp field.
- **Redis**: key scanning and pattern heuristics.

Example flow (API):

```bash
# 1) Connect
curl -X POST http://localhost:3001/api/sources \
  -H "Content-Type: application/json" \
  -d '{"id":"primary-db","type":"postgres","host":"db","database":"app","username":"app","password":"secret"}'

# 2) Scan schema
curl -X POST http://localhost:3001/api/sources/primary-db/scan

# 3) Start monitoring
curl -X POST http://localhost:3001/api/sources/primary-db/monitor \
  -H "Content-Type: application/json" \
  -d '{"pollIntervalMs":10000,"batchSize":200}'
```

## Request Logging + AI Analysis

GhostTrace logs all requests and can auto-analyze suspicious ones:

AI analysis is triggered for:

- Error status codes (400/401/403/404/429/500)
- Slow responses (`>= 2000ms`)
- Suspicious payload patterns (SQLi, XSS, traversal hints)

You can manually trigger analysis via API:

```bash
curl -X POST http://localhost:3001/api/logger/logs/log-123/analyze
```

Request, route, and audit log entries use UUIDs for traceability.

## IDS (Intrusion Detection System)

GhostTrace includes an application-level IDS that inspects HTTP activity for:

- High-risk signatures (SQLi/XSS/path traversal)
- Suspicious user agents (automation/CLI clients)
- Off-hours access patterns
- New IP or new geo locations
- Sensitive endpoints accessed by bots

To enable blocking, set:

```env
IDS_ENABLED=true
IDS_BLOCK=true
IDS_BLOCK_THRESHOLD=85
```

## AI Providers and Configuration

GhostTrace supports multiple AI backends and a fallback chain:

- **OpenAI-compatible** (OpenAI, Grok, LM Studio, vLLM, etc.)
- **Anthropic Claude**
- **Google Gemini**
- **Ollama** (local)

Example: call the completion endpoint:

```bash
curl -X POST http://localhost:3001/api/ai/complete \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Summarize the incident","jsonMode":true}'
```

Stream responses:

```bash
curl -N -X POST http://localhost:3001/api/ai/stream \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Stream a SOC summary"}'
```

## Security Policies

Policies define threat thresholds and auto-block behavior.

```bash
curl -X POST http://localhost:3001/api/policies \
  -H "Content-Type: application/json" \
  -d '{"name":"Strict","enabled":true,"blockOnThreat":true,"riskBlockThreshold":60,"rateLimitPerWindow":200}'
```

## Integrations (Webhooks + External Ingest)

Create a webhook:

```bash
curl -X POST http://localhost:3001/api/integrations/webhooks \
  -H "Content-Type: application/json" \
  -d '{"name":"PagerDuty","url":"https://example.com/hook","events":["alert.created"]}'
```

Ingest external alerts:

```bash
curl -X POST http://localhost:3001/api/integrations/ingest \
  -H "Content-Type: application/json" \
  -d '{"title":"WAF Alert","severity":"high","ip":"203.0.113.9","description":"Blocked SQLi"}'
```

## Plugins (Custom Detectors)

Register custom anomaly detectors at runtime:

```javascript
const { pluginRegistry } = require('ghosttrace/core/pluginRegistry');

pluginRegistry.register({
  name: 'custom-user-agent',
  version: '1.0.0',
  detect(activity, profile) {
    if (/curl|wget/i.test(activity.userAgent || '')) {
      return [{
        type: 'automation_detected',
        severity: 'medium',
        description: 'CLI client detected',
        metadata: { userAgent: activity.userAgent },
        anomalyScore: 0.7,
      }];
    }
    return [];
  },
});
```

## API Reference (SOC Server)

Most endpoints below are served by the dashboard server on `GHOST_PORT`.
Behavioral tracking endpoints are available when mounted on your app server.

### Auth
- `POST /api/auth/setup` – initial admin setup
- `POST /api/auth/login` – login, returns auth cookie
- `POST /api/auth/logout` – clear session
- `GET /api/auth/me` – session check
- `GET /api/auth/users` – list users (admin)

### SOC / Alerts / Incidents
- `GET /api/soc/command-center` – KPI snapshot
- `GET /api/soc/feed` – SSE feed (every 3s)
- `GET /api/alerts` / `GET /api/alerts/:id` / `PATCH /api/alerts/:id`
- `POST /api/incidents` / `GET /api/incidents/:id` / `PATCH /api/incidents/:id`

### Threat Detection
- `POST /api/threats/analyze`
- `POST /api/threats/explain`
- `GET /api/threats/events`
- `GET /api/threats/profile`
- `GET /api/threats/stats`
- `GET /api/threats/plugins`
- `POST /api/threats/suspicious`
- `DELETE /api/threats/suspicious`
- `GET /api/threats/feed` (SSE)

### Hunt / Audit / Policies
- `POST /api/hunt/query` – advanced alert search
- `GET /api/hunt/profiles`
- `GET /api/hunt/iocs`
- `GET /api/audit`
- `GET /api/policies`
- `POST /api/policies`

### Logger / Route Monitor
- `GET /api/logger/logs` / `GET /api/logger/logs/:id`
- `GET /api/logger/logs/live` (SSE)
- `POST /api/logger/logs/:id/analyze`
- `GET /api/routes/routes` / `GET /api/routes/logs`
- `GET /api/routes/stats`

### Behavioral Tracking
- `POST /api/behavior/track` – direct activity ingestion
- `GET /api/behavior/history/:userId`
- `GET /api/behavior/stats/:userId`

### Data Sources / Geo / AI
- `GET /api/sources` / `POST /api/sources` / `POST /api/sources/:id/scan`
- `POST /api/sources/:id/monitor` / `GET /api/sources/jobs/all`
- `GET /api/geo/globe` / `GET /api/geo/stream` (SSE)
- `GET /api/ai/status` / `GET /api/ai/providers`
- `POST /api/ai/complete` / `POST /api/ai/stream`


## Encryption and Secrets

If no key is provided, GhostTrace generates and stores one at:

```
./data/ghosttrace.key
```

You can also supply your own:

```env
DATA_ENCRYPTION_KEY=your-strong-key
GHOST_REQUIRE_ENCRYPTION=false
GHOST_ENCRYPTION_KEY_PATH=
```

## Route Registration (Immediate)

To show routes in the Route Monitor without waiting for a request, pass the Express app:

```javascript
app.use('/api', ghosttrace.secure({ path: '/api', app }));
```

## Dashboard Security

By default the dashboard is private (localhost only). To expose it safely:

```env
GHOST_DASHBOARD_PUBLIC=true
GHOST_DASHBOARD_IPS=192.168.1.100,10.0.0.50
GHOST_DASHBOARD_RATE_LIMIT=100
```

## Authentication and Roles

GhostTrace uses cookie-based JWT auth for the dashboard:

- Auth cookie: `auth_token` (HTTP-only, 7 days)
- Roles: `admin` and `analyst`
- Admin-only APIs: users, policies, integrations, data sources

You can manage users through the dashboard UI or via:

```bash
curl http://localhost:3001/api/auth/users
```

## Behavioral Tracking API (Direct Ingestion)

If you want to feed events without the middleware (standalone server or your own mount),
use:

```bash
curl -X POST http://localhost:3001/api/behavior/track \
  -H "Content-Type: application/json" \
  -d '{"userId":"u-1","activityType":"login","ipAddress":"198.51.100.3"}'
```

## Configuration

```env
# Admin (optional)
GHOST_ADMIN_EMAIL=admin@company.com
GHOST_ADMIN_PASS=secure-password

# Ports
GHOST_PORT=3001

# Security
GHOST_BLOCK_THRESHOLD=70
GHOST_RATE_LIMIT=120
GHOST_BLOCK_ON_THREAT=true

# API / Auth rate limits (per 15 minutes)
API_RATE_LIMIT_MAX=500
AUTH_RATE_LIMIT_MAX=30

# IDS
IDS_ENABLED=true
IDS_BLOCK=false
IDS_BLOCK_THRESHOLD=85

# Geo lookup
GEO_LOOKUP=true
GEO_SERVER_LAT=51.5074
GEO_SERVER_LON=-0.1278
GEO_SERVER_LABEL=Protected App

# Database (embedded SQLite)
GHOST_DATA_DIR=./data
GHOST_DB_PATH=./data/ghosttrace.sqlite

# AI
GHOST_AI_PROVIDER=openai
GHOST_AI_KEY=sk-...
GHOST_AI_MODEL=gpt-4o-mini
AI_TIMEOUT_MS=60000
AI_LIVE_LOGS=true
```

## Rate Limiting Behavior

GhostTrace applies three distinct rate limiters:

- **BehavioralDNA** (per minute, per client DNA + IP): `GHOST_RATE_LIMIT` (default `120`)
- **API** (`/api/*`, per 15 minutes): `API_RATE_LIMIT_MAX` (default `500`)
- **Auth** (`/api/auth/*`, per 15 minutes): `AUTH_RATE_LIMIT_MAX` (default `30`)

Set any of these to `0` to disable that limiter.

## Advanced Tuning (Environment)

```env
# Anomaly engine tuning
SIGMA_THRESHOLD=2.5          # Z-score threshold for stats anomalies
RISK_DECAY=0.98              # Risk score decay factor
MAX_FAILED_ATTEMPTS=5        # Failed login threshold for brute force

# Request logger limits
LOG_MAX_ENTRIES=2000

# Data source polling
MONITOR_POLL_MS=10000
```

## Tests

Run the automated test suite:

```bash
npm test
```

This suite covers IDS behavior, DNA buckets, and UUID formatting.

## Production Checklist

- Set dashboard IP whitelist or keep private
- Use a strong admin password
- Enable encryption key (automatic or explicit)
- Use PostgreSQL for multi-instance deployments
- Back up ./data/ghosttrace.sqlite if staying on SQLite
- Tune thresholds and rate limits to your traffic

## Troubleshooting

- If you see "No routes registered", ensure you passed `{ app }` to `secure()`.
- If SOC or Hunt shows "Database error", verify DB credentials or use SQLite.
- If client details are missing, ensure the dashboard is running on port 3001.
- If AI requests show "fetch failed", verify the provider base URL, API key, and local service availability (Ollama/LM Studio).

## License

MIT License. See `LICENSE`.
