# MCProxy — DECISIONS

Every non-obvious choice and why. Updated as the build proceeds. The spec is the binding
contract; where we deviate or choose among options, it is recorded here.

## Versions / protocol targets (verified against the spec baseline)

- **Accept on the proxy**: protocol versions `2026-07-28`, `2025-11-25`, `2025-06-18`,
  `2025-03-26`. No version header → assume `2025-03-26` (per spec). Best-effort legacy
  HTTP+SSE (`2024-11-05`) as *upstream-only* if cheap, never compromising the core.
- **Forward**: clients' requested version passed through; negotiated version recorded per
  connection. If upstream rejects a version, forward that rejection faithfully.
- **JSON-RPC batching**: spec added it `2025-03-26`, removed `2025-06-18`. Proxy handles single
  messages primarily but **tolerates** (does not crash on) a batch from an old client.
- Native library: we target `@modelcontextprotocol/sdk` v1.32.x for the **fake upstream fixture**
  only. The proxy core deliberately does **not** depend on the SDK (raw JSON-RPC passthrough
  preserves unknown fields byte-for-byte, which is core to the transparency guarantee).

## Language & runtime

- **TypeScript strict everywhere.** Node >= 22 (has global `fetch`/`undici`, `node:test`/Vitest).
- **Proxy core**: raw `node:http` + `undici`, minimal dependencies, so it is boring, fast, and
  audit-able. Not Fastify, not Next.js route handlers, not serverless. Reasons: streaming SSE,
  long-lived connections, WS fan-out, per-module isolation, and per-invocation timeouts that
  serverless can't honour. Isolation: dashboard crash must not take down proxying, and vice versa.
- **Web app**: Next.js App Router (marketing + dashboard + REST API). Supabase Auth.
- **Redis**: in-process fallback for single-instance; required for multi-instance. Documented.

## Data / auth decisions

- **Supabase for Auth + Postgres ONLY.** No Realtime (own WS service), no Storage / Edge
  Functions in v1. If Edge Functions become justified later, record it here first.
- **Auth providers**: email+password and GitHub OAuth minimum. Email verification + password
  reset per Supabase best practice. No custom password storage.
- **API keys**: `mcp_live_<base62 ≥32 chars>`. Stored as SHA-256 with per-key salt + prefix/last4.
  High-entropy random keys make fast salted SHA-256 acceptable over Argon2id here (documented
  trade: performance of lookup × correctness; Argon2id is defensible but slower at key-verify
  which runs on the hot proxy path). Revisit if this relaxes under load.
- **Upstream credentials / OAuth tokens**: AES-256-GCM at rest, per-record nonce, key-version
  field for rotation. Key from env/KMS, never committed.
- **RLS** on every table; proxy core uses a **restricted DB role** (insert logs; read
  keys/endpoints/policies) rather than full service-role whenever it can connect via DATABASE_URL.
  Service-role key is server-agnostic only (dashboard server + migration runner), never browser.
- **owner_id pattern** used from day one (users.id) so orgs can be added without reshaping.

## Policy modelling

- Policy is stored as **versioned `jsonb`** with a schema-version field, one row per user
  (global defaults) + one per endpoint. Rationale: single-source atomic read/write, easy audit
  diff (before/after JSON), schema evolution via explicit version bump instead of a rigid table.
  A separate `policy_rules` case is not needed in v1; the `policy` column + `audit_log` cover it.

## Redaction & retention

- Arguments/results stored **as-is after redaction** (they are the product) — but privacy page
  states exactly this, and per-endpoint "metadata-only" and "no-results" toggles exist per spec.
- Retention = newest **1,000 tool_calls/user**, enforced by scheduled job + opportunistic trim
  on insert batches. This is a storage bound, never a usage cap. Audit 90 days.
- Stored payload cap 64 KB per argument/result field (configurable), `truncated` flagged.

## MCP client key auth

- Support `?apiKey=` (query) because many clients can't set headers, but **recommend** and
  prefer `Authorization: Bearer <key>` / `X-Api-Key` header (§10). Query keys leak into logs /
  browser history — we redact them in all logs/errors/analytics and warn in the UI/docs.
- Never log the full proxy URL with a key anywhere.

## Streaming approach

- Upstream `text/event-stream` is streamed incrementally (no full buffering), tee-ing events for
  logging. Support progress notifications mid-stream, client disconnect → abort upstream, stall →
  idle timeout, malformed SSE frames tolerated without hanging the client.

## OAuth upstream (deferred)

- Static credential upstreams first. OAuth 2.1 upstream support is a **STOP AND ASK checkpoint**
  before we begin §10.3.3 work — we will confirm target servers/scope first. No token
  passthrough, ever (confused-deputy / audience-binding). Design `/.well-known/oauth-protected-resource`
  for MCProxy's own /mcp now; ship if cheap.

## Testing framework

- **Vitest** unit/integration; **Playwright** E2E; fake upstream fixture on the official SDK.
  Fake upstream hosts deterministic "moving" tools (definition changes) to test pinning/drift.

## Open items awaiting decision/accounts

- Supabase project & credentials (needed Phase 2). Redis host (optional until multi-instance).
- Domain purchase + hosting (STOP AND ASK before spend).
## Phase 1 build notes (recorded as built)

- **Proxy core transport**: raw `node:http` server + `undici Client` for outbound. Recommended
  decision from §3.1 (boring, fast, isolated) confirmed in practice.
- **DNS pinning approach**: undici does not honor `connect.lookup`; we connect to the
  SSRF-validated **IP literal** (no further DNS at connect) and preserve the original hostname via
  the `Host` header (HTTP) and TLS `servername` (SNI for name checks). Concrete production TLS/cert
  edge cases to finish in Phase 3.
- **Key auth dev gate**: Phase 1 has no DB yet, so `/mcp` uses an explicit dev gate
  (`PROXY_AUTH_REQUIRED` + `PROXY_ALLOWED_KEYS`). When auth is required but no allowed keys are
  configured, the proxy denies everything (never an open relay). Real salted-hash key verification
  arrives with Supabase in Phase 2/3.
- **SDK tool-callback errors**: the high-level `McpServer` turns any thrown callback error into an
  `isError` tool result, not a JSON-RPC error. Genuine protocol-error tests need a dedicated
  malformed-response upstream mode (added in the proxy/phase-3 test suite), not a throwing tool.
- **npm workspaces scripting**: root `npm run test` maps to `test:unit -ws` because workspaces use
  `test:unit` (vitest). Keep the names aligned.
