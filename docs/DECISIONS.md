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

## Protocol version matrix (verified against @modelcontextprotocol/sdk 1.32.3)

`SUPPORTED_PROTOCOL_VERSIONS = ['2025-11-25' (LATEST), '2025-06-18', '2025-03-26', '2024-11-05', '2024-10-07']`
with `DEFAULT_NEGOTIATED_PROTOCOL_VERSION = '2025-03-26'` (matches spec: no version → 2025-03-26).

**The SDK does NOT implement 2026-07-28** (the spec's current stateless version with
`server/discover`, `_meta` protocol version/capabilities, and `MCP-Protocol-Version` /
`Mcp-Method` / `Mcp-Name` mirroring headers). The 2026-07-28 feature set is ahead of the released
SDK. Consequences and plan:
- Our **proxy core never depends on the SDK**; it forwards raw JSON-RPC bodies byte-for-byte
  (transparency requirement). For a client that speaks 2026-07-28, the proxy must pass through
  `2026-07-28` and the mirroring headers **without SDK parsing** — i.e. raw passthrough. This is
  compatible, because an unsupported/mismatched version is rejected by the *upstream* and forwarded
  faithfully by us; we never re-implement 2026-07-28 ourselves.
- The **fixture** (SDK-based) supports 2025-11-25 sessionful and the SDK's own stateless transport
  (`sessionIdGenerator: undefined`, still on the 2025-11-25 protocol). A **true 2026-07-28 raw
  upstream fixture** (server/discover + header mirroring) is planned for the proxy core/Phase-3
  integration suite so we can prove 2026-07-28 end-to-end through raw passthrough.
- Accept-on-proxy: `2026-07-28`, `2025-11-25`, `2025-06-18`, `2025-03-26` (+ tolerate older).

## npm audit triage (recorded 2026-12-29, SDK 1.32.3, zod deduped 3.25.76)

- **Production runtime: 1 high — zod `<4.6.6` (GHSA-mrhx-c7xc-m3w5): memory exhaustion on
  oversized constrained collections.** The fix requires zod@4; the SDK pins zod@3 (via
  `zod-to-json-schema`), so a full fix cannot land yet without breaking SDK compatibility.
  Mitigations (documented accepted risk): (1) every zod boundary is reached only after our
  request/response **body-size caps** (10 MB default) limit input size; (2) our boundary schemas use
  **unconstrained** `z.record(z.string(), z.unknown())` / strings — not pathological constrained
  collections; (3) tracked: revisit on zod@4 adoption when the SDK supports it.
- **Dev/test only (not shipped):** vitest/vite path-traversal + code-injection (moderate),
  esbuild dev-server cross-site request (moderate), tinypool prototype-pollution→RCE (critical ×2,
  vitest worker options), zod (already counted). These never reach production artifacts.
- CI wires `npm audit --omit=dev` (non-blocking) on every push; the remaining prod item is the
  documented zod@3 accepted-risk above.

## Key hashing — revision (recorded during proxy/db implementation)

- **Peppered HMAC-SHA256** replaces per-key random-salt+HASH. Stored `key_hash = HMAC-SHA256(pepper, secret)`
  where `pepper` is a server-side secret (`KEY_HASH_PEPPER`, required in prod). Rationale: the key `secret`
  is ≥32 high-entropy base62 chars, so a per-key salt adds negligible security over a constant server pepper;
  a constant pepper makes the stored hash directly usable as the fast B-tree lookup index (no extra lookup
  column) while still defeating raw-SHA256 rainbow tables. `key_salt` column stores the version string.
- **Revocation cache**: key verification results cached ≤30s TTL (documented default); a revoked/expired key
  is reflectible within that window. The 30s bound is the documented revocation latency (§4.2/§10.1).

## Proxy↔DB wiring (Phase 3 core now real)

- Proxy core authenticates via `findActiveKeyByHash` against Postgres, evaluates policy (global
  `user_policies` blocklist/allowlist + argument rules) BEFORE any upstream fetch, and logs every proxied
  request into `tool_calls` via an async batched buffer (fail-open with a drop counter). Retention trims to
  the newest 1,000 calls/user. `/mcp` returns `X-MCProxy-Request-Id` + `Server-Timing: overhead;dur=..., upstream;dur=...`.
- **SDK progress caveat**: the high-level `McpServer` batches all server→client notifications with the final
  response into one SSE `data:` event, so a "streaming_tool" held in the fixture does not produce true
  incremental progress. The proxy's no-full-buffering streaming is proven via a raw multi-event SSE fixture
  endpoint (`/sse-test`) that emits time-spaced events — asserted first-event-arrives-before-stream-ends, plus
  client-abort closes upstream (logged `client_aborted`).
- Local Postgres 15 installed via apt in the dev sandbox (no docker); CI runs a `postgres:15` service container
  and applies migrations before tests.

## Saved endpoints + upstream static auth (extended proxy)

- **`/mcp/<endpointId>`** route added (§5.4): resolves an `endpoints` row owned by the authed
  user, merges per-endpoint policy over the user's global policy, and (for `upstream_auth_type =
  bearer`) decrypts `upstream_auth_encrypted` (AES-256-GCM, `ENCRYPTION_KEY`) and injects it as the
  upstream `Authorization` header. Unknown endpoint → 404 JSON-RPC `-32061`.
- **Client key never forwarded upstream**: the proxy strips the client's `Authorization`
  (MCProxy API key) header before forwarding; only the endpoint's own credential is injected. Test
  proves a fixture requiring `Bearer upstream-tok` succeeds only via injection (i.e. the client key
  alone is not what authenticates upstream). Ad-hoc `?url=` forwarding injects no upstream auth.
- Encryption helper `@mcproxy/shared` `encryptSecret/decryptSecret` (§6.2): AES-256-GCM, per-record
  nonce, key-version tag. Local sandbox uses a dev `ENCRYPTION_KEY`; prod must set a real secret.

## Proxy envelope classification (verified)

- `parseEnvelope` (apps/proxy/src/server.ts, exported for tests) classifies a raw body into
  {id, method, toolName, arguments, version}. It tolerates JSON-RPC batches (uses the first request),
  tolerates unknown/empty methods (forwarded raw), and returns null on malformed/empty/non-JSON
  without throwing — covered by dedicated unit tests (test/envelope.test.ts).
- **Stateless = no session**: verified by curl that the fixture in stateless mode returns NO
  `Mcp-Session-Id` header (line 547 of the SDK: `sessionId = sessionIdGenerator?.()`). Sessionful mode
  returns one. Real curl traces (initialize -> tools/list -> tools/call echo) pasted into run notes
  for both modes.

## Endpoint "test connection" probe (§4.3)

- `probeEndpoint` (apps/proxy/src/probe.ts) performs a real initialize + tools/list against an
  upstream via the SAME SSRF guard as proxying, and returns {ok, protocolVersion, serverInfo,
  toolCount, tools, latencyMs, authStatus}. Supports optional bearer credential and tolerates both
  SSE and JSON responses. This is the reusable backend for the dashboard "Test connection" button.
  Verified by integration tests against the fixture (auth-required + auth-optional + SSRF/localhost blocks).
