# nova-api

The cloud half of Nova OS. Two endpoints, no dependencies, Node 18+.

| Endpoint | What it does |
| --- | --- |
| `GET /health` | Service status and version. |
| `GET /api/inspect?url=…` | Reverse-engineers a live page: title/identity, detected stack, security headers with a grade, cookies, scripts, forms, discovered API endpoints, asset counts, timings. Static only — nothing is executed. |
| `GET /api/headers?url=…` | Raw response headers and status. |
| `GET /api/proxy?url=…` | Streams a page through this server with a `<base>` injected and embed-blocking policies removed, so the Nova Browser can display sites that refuse framing. Links stay on the proxy so navigation does not hit the embed wall again; forms are disabled. |

Safety: http/https only, private and loopback addresses refused, 15 s timeout, 6 MB cap.

## Run locally

```bash
node server.js          # http://localhost:10000
```

## Deploy

The repo auto-deploys to Render as a web service (`node server.js`). Set `PORT` only if the host requires it — Render injects it.

Built for Nova OS by MausBot.
