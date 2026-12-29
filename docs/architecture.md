# MCProxy — Phase 0 Plan

This document is the Phase 0 plan mandated by the spec: architecture, repo layout, data
model, threat model summary, phase list with exit criteria, and required external accounts /
env vars. It is kept current as the build progresses.

## 1. What we are building (one line)

A hosted, **free**, no-usage-cap MCP proxy/gateway that sits between a user's MCP client and
an arbitrary upstream MCP server, giving visibility (live logged tool calls), control
(block/allow/approve/redact), safety (SSRF guard, tool-definition pinning, abuse limits,
secret handling) and audit — all served from a single copy-paste URL.

## 2. Architecture

```
                        ┌─────────────────────────────┐
  MCP client ──HTTPS──▶ │ Proxy core (Node, N inst.) │ ──HTTPS──▶ Upstream MCP server
  (Claude/Cursor/…)     │  /mcp  /mcp/:endpointId     │            (user-supplied URL)
                        │  policy · log · stream      │
                        └──────┬───────────┬──────────┘
                               │           │ publish events
  Browser ──HTTPS──▶ Next.js app      Redis pub/sub
  (dashboard)        (site + API)          │
       │                   │          WebSocket service ──WSS──▶ Browser (live feed)
       └──────WSS──────────┴───────────────┘
                               │
                        Supabase (Postgres + Auth)
```

- **Stack**: TypeScript strict everywhere. Next.js (App Router) for site+dashboard+REST API.
  Proxy core = a separate long-lived Node process (raw `node:http` + `undici`, deliberately
  minimal deps) — NOT Next.js route handlers / serverless, because streaming SSE passthrough,
  long-lived connections, WebSocket fan-out and per-invocation execution timeouts do not fit a
  serverless model and isolation matters. WebSocket service runs in the proxy process initially
  (separate module/port) designed to split out later.
- **Data/auth**: Supabase (Postgres + Supabase Auth). RLS on every table. **No Supabase
  Realtime** — the live feed is our own WebSocket service. **No Supabase Storage / Edge
  Functions** in v1.
- **Queue/cache/pub-sub**: Redis (Upstash or self-hosted later). Single-instance mode works
  without Redis (documented); multi-instance requires it.
- **ORM/migrations**: raw SQL migrations checked in as source of truth; Drizzle for type-safe
  queries in the proxy/dashboard.

## 3. Repo layout

```
/workspace
  package.json                 # npm workspaces root
  tsconfig.base.json
  .env.example                 # every env var documented
  docker-compose.yml           # local: redis + fake upstream
  .github/workflows/ci.yml
  docs/
    architecture.md            # this file
    DECISIONS.md
    SECURITY.md
    RUNBOOK.md
  packages/
    shared/                    # zod schemas, JSON-RPC types, error codes, retention consts, env validation
    fixtures/                  # fake MCP upstream (official SDK) for tests + local dev
  apps/
    proxy/                     # proxy core + WS service (Node http + undici + zod)
    web/                       # Next.js dashboard + site + REST API
```

## 4. Data model (v1 minimal, owner_id future-proofed)

Tables (all enforced by checked-in SQL migrations, RLS on everything):

- `users` — mirror of Supabase Auth user (id, email, created_at, settings jsonb)
- `api_keys` — id, user_id, name, key_hash, key_salt, prefix, last4, created_at, last_used_at, expires_at, revoked_at
- `endpoints` — id, user_id, name, upstream_url, upstream_auth_type, upstream_auth_encrypted, policy jsonb, timeout_s, created_at, last_health_at, last_health_status
- `tool_calls` — id, user_id, api_key_id, endpoint_id?, upstream_host, method, tool_name, status, arguments/result/error jsonb?, redacted, truncated, request_bytes, response_bytes, overhead_ms, upstream_ms, total_ms, client_name/version, protocol_version, request_id, created_at
- `tool_definitions` — id, endpoint_id, tool_name, definition jsonb, definition_hash, first_seen_at, last_seen_at, pinned, drift_status
- `policy_rules` — versioned jsonb policy rows (global per user + per endpoint), see DECISIONS
- `approvals` — id, user_id, endpoint_id, tool_name, arguments jsonb, status, requested_at, decided_at, decided_via, request_id
- `audit_log` — id, user_id, action, target, metadata jsonb, ip, created_at
- `oauth_connections` — only when OAuth upstream support ships (§10.3)

Fields carrying secrets (`upstream_auth_encrypted`, OAuth tokens) are AES-256-GCM encrypted
at rest with per-record nonce + key-version; API keys stored only as salted hashes.

## 5. Top-level flow for a proxied call

1. Parse `url`+`apiKey` (query) or `/mcp/<endpointId>` + header key. Reject malformed early.
2. Authenticate key (hash lookup), resolve user + key + endpoint config. Check kill-switches.
3. Abuse limits (rate + concurrency) per key/IP — safety limits, not quotas.
4. SSRF-validate upstream URL **on every request** (DNS can change).
5. Parse JSON-RPC envelope; classify method (tools/call is primary).
6. Policy evaluation (block/allow/argument-rules/approval). Blocked → §5.3 error, upstream never called.
7. Forward to upstream w/ correct credentials, streaming response back, tee-ing for log.
8. Log asynchronously (bounded buffer + batched inserts; fail-open for logging, fail-closed for policy).
9. Publish live event to user's WS channel.
10. Retention job trims to newest 1,000 tool_calls per user.

## 6. Threat model summary (full detail in SECURITY.md)

| Threat | Mitigation |
| --- | --- |
| SSRF via `url=` (metadata/localhost/private) | SSRF guard every fetch, DNS pinning, redirect re-validation |
| API key leak (query/logs/referrers) | header auth, log scrubbing, prefix scanning, rotation, no-referrer |
| Cross-user access (IDOR/WS/RLS) | RLS + server checks, unguessable ids, WS auth binds user, tests |
| Tool poisoning / rug-pull | definition pinning + drift blocking |
| Prompt injection via tool results | out-of-scope to solve; surface faithfully, redact, docs warning |
| Approval fatigue / spam | pending caps, rate limits, always-allow exceptions |
| DoS (huge payloads, slow upstream) | size caps, timeouts, concurrency limits, backpressure |
| Confused deputy / token passthrough | §10.3 rules, audience binding |
| Log injection / stored XSS | escape everywhere, CSP, treat upstream content hostile in UI |
| Supply chain | lockfile, CI audit, pinned actions, minimal proxy deps |
| Insider / DB breach | hashed keys, encrypted upstream secrets, metadata-only mode, retention bound |

## 7. Phases with exit criteria

Each phase ends green (typecheck, lint, unit tests) + its acceptance criteria, demoable, with
DECISIONS current, and commits clean. If the phase's core is broken we do not start the next.

1. **Plan + scaffold** — this doc, monorepo, CI, env validation, docker-compose local, fake upstream. *Exit: repo builds & lint/tests green; fake upstream serves real MCP methods.*
2. **Auth + keys + dashboard shell** — Supabase Auth, API keys, design system, RLS + migrations.
3. **Proxy core** — `/mcp?url=&apiKey=` ad-hoc path, SSRF guard, blocklist policy, logging + retention, error model, version matrix.
4. **Live feed** — WS service + Redis fan-out, overview + detail screens.
5. **Endpoints + policies** — saved endpoints, test connection, full policy editor, argument rules, monitor mode, kill switches.
6. **Pinning + approvals + redaction** — §9.3–9.5, approvals inbox.
7. **Upstream auth** — static credentials; then OAuth (§10.3.3) — **STOP AND ASK checkpoint** first.
8. **Hardening** — security tests, load sanity, observability, alerts, docs + landing, export/delete, runbook, staging→prod.

## 8. External accounts / resources needed

| Resource | Purpose | Status |
| --- | --- | --- |
| Supabase project | Auth + Postgres + RLS | **NOT created** (needs credentials) |
| Redis (Upstash/self-hosted) | ratelimit, approvals, WS fan-out, caches | Not created; optional single-instance |
| Domain `mcproxy.io` | site, proxy URL shape, WS | Not purchased (**STOP AND ASK** before spend) |
| GitHub repo | source + GitHub Actions CI | repo `mcproxy` via github_push |
| Vercel/Fly/Render/Cloudflare | hosting web + proxy containers | Not chosen; free tiers only to start |
| Notion/Sentry/etc. | observability (optional) | optional |

Env vars documented in `.env.example`.

## 9. STOP AND ASK gates inherited from spec

Before: OAuth upstream support (§10.3.3); any change to free/no-cap model, 1,000-call
retention, Supabase-Realtime ban, or `/mcp?url=&apiKey=` shape; spending money or creating
external accounts in owner's name; or if a real MCP client cannot work with the URL shape.
Everything else: decide, document, build, prove, report honestly.