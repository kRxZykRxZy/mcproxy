# MCProxy — SECURITY

Threat model, controls, and vulnerability reporting. Design-first: every control below is
implemented, not aspirational.

## Reporting

Report a vulnerability privately to security@ (owner inbound; set an address before launch) —
or, during development, via a private issue to the maintainer. Please do not file public issues
for responsive-disclosure style findings. Include steps to reproduce and impact.

## Fail-closed vs fail-open (authoritative)

- **Fail CLOSED** (deny by default): policy decisions, blocked tools, approval requirements,
  authentication/authorization, SSRF validation, secret handling.
- **Fail OPEN** (continue but count + alert): logging/metrics persistence. If the DB write fails,
  proxying still succeeds; the dropped log is counted and alerted.

## Threat model

| Threat | Mitigation |
| --- | --- |
| **SSRF** via `url=` (cloud metadata `169.254.169.254`, localhost, RFC1918, link-local, multicast, IPv6 variants) | Mandatory SSRF guard on **every** upstream fetch (not just at save time — DNS can change). Allow only http/https (https in prod except explicit insecure toggle; localhost only allowed by a dev flag never true in prod). Resolve + reject private/loopback/link-local/multicast/reserved (incl. `::1`, `fe80::/10`, `fc00::/7`, `100.64.0.0/10`). DNS pinning: connect to the validated IP with correct Host/SNI (defeats rebinding/TOCTOU). Re-validate every redirect (max 3), strip credentials cross-host. Reject embedded creds, non-standard low ports (except 80/443), search-domain hostnames. Same guard for endpoint "test" and OAuth discovery. |
| **API key leak** (query string, logs, referrers) | Header auth preferred; query `apiKey=` supported but warned. Global log scrubber redacts `apiKey=`, `Authorization:`, known secret patterns in every log line/error/analytics event. No-referrer policy on dashboard. Rotation flow. Prefix scanning (report `mcp_live_` hits). Keys shown once, stored hashed. |
| **Cross-user data access** (IDOR on endpoints/logs, WS channel, RLS bypass) | RLS on every table + server-side checks. Unguessable endpoint ids / key ids (UUID/nanoid). WS auth binds socket to authenticated user id only; no client-supplied channel names. Cross-user tests (§15) cover REST, WS, id guessing. |
| **Tool poisoning / rug-pull** | Definition pinning + diffing (§9.3). Pinned-definition drift → flag + warn/block/block+approve modes. New tools flagged. Annotations labelled self-declared. |
| **Prompt injection via tool results** | Out of scope to *solve* (we never execute result content). Surface results faithfully, support redaction, and warn users. No MCProxy text/branding injected into results. |
| **Approval fatigue / spam** | Max pending approvals/user (default 20), rate limits, "always allow" exceptions audited, clear UI, timeouts deny by default. No auto-approve on retry; retried identical call is a fresh (rate-limited) approval. |
| **DoS** (huge payloads, slow/large streaming, connection floods) | Body caps (10 MB default req+resp), truncated stored payloads, connect/response/idle-stream timeouts, concurrency + rate limits, WS backpressure (drop/coalesce on slow clients), global circuit breaker. Health endpoints stay up. |
| **Confused deputy / token passthrough** | §10.3: MCProxy API key never forwarded upstream; upstream credentials/tokens never returned to client; no client-token passthrough (audience binding). MCProxy's own key authenticates the client. |
| **Log injection / stored XSS** | Escape everywhere; strict CSP (no inline script except hashed); treat all upstream content (tool names/args/results) as hostile in the dashboard. |
| **Supply chain** | Lockfiles committed; `npm audit` in CI; pinned CI actions; minimal deps in proxy core. |
| **Insider / DB breach** | Keys stored hashed (SHA-256 + salt) so a DB leak yields no usable keys; upstream creds/oauth tokens encrypted at rest (AES-256-GCM); metadata-only logging option; retention bound (1,000 calls/user) limits bulk exposure. |

## Secret handling principles

- Env vars only, validated at boot (fail fast), `.env.example` with dummy values, never committed.
- Supabase service-role key: server-only. Never in browser code or client-facing path.
- Log scrubber: redact `apiKey=`, `Authorization:`, known secret patterns in **every** production
  log line, error report, and analytics event. Sentry with scrubbing enabled; test that an error
  thrown containing a key still leaks nothing.
- Operational logs never carry argument/result content (that's the DB's job, redacted).

## Web controls

- HTTPS/HSTS, secure cookies, CSRF on dashboard mutations, strict CSP, `X-Content-Type-Options`,
  frame denial (`X-Frame-Options`/CSP `frame-ancestors`), CORS allowlist (dashboard origin only
  for `/api/*`; `/mcp` is not a browser API — no permissive CORS).
- Rate-limit auth endpoints, key creation, endpoint test (SSRF-adjacent).
- Origin validation on browser-originated requests to `/mcp` (DNS-rebinding defence), while not
  breaking non-browser MCP clients.

## Upstream auth matrix (§10.3)

1. Public upstream: forward as-is.
2. Static credential (user's own key/token for that upstream): stored encrypted, injected as
   `Authorization: Bearer …` or configured custom header. MCProxy's own key is never forwarded.
3. OAuth 2.1 upstream: MCProxy acts as OAuth client on the user's behalf (authorization-code +
   PKCE, resource param, DCR / metadata as needed). Tokens audience-bound to that upstream,
   encrypted, refreshed proactively; failure → `auth_expired` + clear error, never a loop, never a
   token returned to the client. **Not shipped until the §10.3.3 STOP AND ASK checkpoint.**

Client-token passthrough is **forbidden** and documented as a confused-deputy risk.

## Auditability

All dashboard mutations write to `audit_log`. Account deletion cascades keys/endpoints/logs/audit
and revokes sessions; export-my-data (JSON) before deletion.