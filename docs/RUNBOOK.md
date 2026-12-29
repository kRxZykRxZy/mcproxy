# MCProxy — RUNBOOK

Operational runbook: deploy, rollback, incidents. Kept current; never an afterthought.

## Environments

- **local**: `npm run dev` + docker-compose (Redis + fake upstream) + local Postgres or Supabase local.
- **staging**: full stack on free-tier hosting; migrations run as explicit step.
- **production**: `mcproxy.io` (STOP AND ASK before purchasing domain/hosting).

Same env var names everywhere (`.env.example` is the source of truth).

## Local startup

```bash
npm install
cp .env.example .env            # fill local values
docker compose up -d            # redis (fake upstream is a node process, runs via npm)
npm run build
npm run test                    # unit + integration
```

Proxy core: `npm run dev -w apps/proxy`. Web: `npm run dev -w apps/web`.
Fake upstream: `npm run dev -w packages/fixtures`.

## Deploy (production)

1. CI green on `main` (typecheck, lint, unit+integration, build).
2. **Run migrations** as an explicit step (never auto-destructive).
3. Deploy containers: proxy (long-lived) + web. Web on Vercel/container; proxy/WS as long-lived
   containers. Multicast changes to the reverse-proxy/routing for the new instance count.
4. Health gates: `/healthz` (liveness) and `/readyz` (DB + Redis reachable) must pass before
   traffic is routed to a fresh instance.
5. Confirm metrics: 5xx rate, log-drop counter = 0, retention job ran.

## Rollback

- **Proxy/web**: redeploy previous image/commit. Because we run migrations forward-only and
  additive, a code rollback does not require schema rollback. If a bad migration shipped, restore
  from PITR or apply a forward-fix migration (never destructive rollback in prod).
- **Verify rollback**: health + a real proxied tool call on staging mirror.

## Backups & restore

- Supabase PITR / scheduled dumps enabled. Restore **tested once before launch** and noted here.
  Account/policy data is durable; tool-call logs are intentionally ephemeral (retention 1,000/user).
- Redis: ephemeral (cache/state); on Redis loss, single-instance fallback + alert; state rebuilds.

## Incidents

### Upstream down / DNS fails
502 JSON-RPC error to client; endpoint health flips; no retry of tool calls. Check logs for
upstream host, alert if rate spikes.

### DB down
Proxying continues if policy/key cache warm (documented TTL); logging buffers bounded then drops
with counter + alert; approvals fail closed.

### Redis down
Single-instance fallback when possible; rate limits degrade to in-process; WS fan-out local only;
alert. (Multi-instance + Redis loss ⇒ temporarily reduced routing; scale single-instance until Redis returns.)

### Retention job fails
Alert; DB growth guardrail; manual run documented below.

### Tool-call log drop > 0 sustained
Alert. Check DB write path / batch buffer. Proxying unaffected (fail-open for logging).

### Approval queue stuck
Alert. Check WS event path + pending approvals; decide via REST is independent and still works.

### Deploy during in-flight calls
Graceful drain: stop taking new work, finish in-flight calls up to deadline, close WS with a
reconnect-friendly code. Clients see at most one retryable error.

### Supabase Auth down
Dashboard login unavailable, but existing API keys keep proxying (key auth does not depend on
the Auth service).

## Manual operations

**Manual retention run:**
```sql
-- delete tool_calls older than the newest 1000 per user, per user
DELETE FROM tool_calls t USING (
  SELECT user_id, id FROM (
    SELECT user_id, id, row_number() OVER (PARTITION BY user_id ORDER BY created_at DESC) rn
    FROM tool_calls
  ) x WHERE rn > 1000
) d WHERE t.id = d.id;
```

**Rotate ENCRYPTION_KEY** — add new key as ENCRYPTION_KEY_VERSION+1, re-encrypt on next write;
support old keys for decrypt during transition.

## Cost guardrails / "free" sustainability

Proxying is bandwidth-bound — the main cost driver. Document per-GB math here before enabling
arbitrary public upstreams at scale:
- DB size bounded by the 1,000-call/user retention; alert on DB growth.
- Monitor egress; add an alert. If "free" becomes unsustainable, revisit with the owner before
  changing anything about the model.

## Alerts (thresholds, wired in Phase 8)

Proxy 5xx rate > threshold; log-drop > 0 sustained; DB/Redis down; approval queue stuck; disk / DB
growth vs retention.