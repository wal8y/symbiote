![Symbiote SOC](public/assets/logo-light.png)

# Symbiote SOC

Symbiote is an open-source SOC console for any HTTP backend. It sits in front of a service, or accepts a request event from one, then stores that event, raises alerts, and lets you suppress false positives.

The package name is `venom-soc`. The product name is Symbiote SOC. This project was previously called Venom, and before that GhostTrace.

## Install

```bash
git clone https://github.com/wal8y/symbiote.git
cd symbiote
cp .env.example .env
npm install
npm start
```

Open the console at [http://localhost:3001](http://localhost:3001) and create the first admin on the setup page.

Set `JWT_SECRET` before you share the console. If it is missing or still a published default, Venom writes a machine-local secret to `data/.jwt-secret` and will not use that default.

## Put Venom in front of any backend

Point Venom at the service you already run. Send clients to the proxy. The backend can be any language.

```bash
UPSTREAM_URL=http://127.0.0.1:4000
SERVICE_NAME=billing-api
PROXY_PORT=8080
```

Traffic to `http://localhost:8080` is inspected and forwarded to `UPSTREAM_URL`. Each request is stored as an event tagged with `SERVICE_NAME`. The same file works for more than one service: run one Venom process per service, or send events with a different `service` field.

`venom.example.json` is the same settings as a file. Start with `VENOM_CONFIG=./venom.json`. Environment variables win over the file.

Set `VENOM_PROXY=false` to run the console without a proxy.

## Send events from any backend

`POST /api/v1/events` accepts one request event. Venom does not store the body. Send a hash if you need to correlate it later.

```bash
curl -X POST http://localhost:3001/api/v1/events \
  -H 'content-type: application/json' \
  -H "x-venom-key: $VENOM_INGEST_KEY" \
  -d '{
    "service": "billing-api",
    "method": "POST",
    "path": "/login",
    "status": 401,
    "srcIp": "203.0.113.8",
    "userId": "user-1",
    "userAgent": "curl/8.0",
    "bodyHash": "sha256:...",
    "occurredAt": "2026-12-14T00:00:00.000Z"
  }'
```

Stable fields are `service`, `method`, `path`, `status`, `srcIp`, `userId`, `userAgent`, `bodyHash`, and `occurredAt`. `path` must start with `/`. A query string on `path` is stored separately and is still inspected. The request body is not. In production the route rejects requests until `VENOM_INGEST_KEY` is set. In development, a missing key is allowed so you can try the route locally.

Signed-in operators can read recent events at `GET /api/v1/events?service=billing-api`.

Events older than `EVENT_RETENTION_DAYS` (default 14) are deleted on startup.

## Alerts and false positives

A finding above `VENOM_ALERT_THRESHOLD` (default 40) becomes an alert on that service and path. Acknowledge and resolve it in the console.

Marking an alert as a false positive writes a suppression for that service, path, and rule. The suppression lasts `SUPPRESSION_DAYS` (default 7). Matching detections are not turned into new alerts until it expires.

## Webhooks

Webhooks are stored in the platform database and survive a restart. Venom POSTs `{ "event": "alert.created", "data": { ... } }` to each endpoint subscribed to `alert.created`. A webhook that fails does not fail the alert.

## Express apps

An Express app can still load Venom in process:

```javascript
const express = require('express');
const venom = require('venom-soc');

const app = express();
app.use(express.json());

(async () => {
  await venom.init({ app });
  app.use('/api', venom.secure({ path: '/api', app, serviceName: 'billing-api' }));
  app.listen(4000);
})();
```

The proxy and `POST /api/v1/events` are the integrations that do not care what language the backend uses.

## Console

The dashboard on port 3001 includes the command center, alerts, incidents, hunt, audit log, policies, and the traffic map. The platform database is SQLite in `data/` unless you configure another database. Do not commit that file.

## Development

```bash
npm test
```

GitHub Actions runs the same command on Node 20.

## License

MIT. See [LICENSE](LICENSE).
