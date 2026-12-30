# HeaderProbe — HTTP Security & Protocol Inspector

Edge-native Cloudflare Worker utility for auditing HTTP response headers, OWASP security posture, HSTS, CSP directives, and Cache-Control telemetry.

## Endpoints

- `GET /` — Responsive dark/light web UI (mobile-safe at 390px).
- `GET /health` — Health check returning `{"ok":true}`.
- `POST /api/inspect` — Inspects either a live URL (`{"url":"https://example.com"}`) or raw HTTP response headers (`{"raw":"HTTP/2 200\n..."}`) and returns a scored OWASP report.