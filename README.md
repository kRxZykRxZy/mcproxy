# MCProxy

A hosted, **free** (no usage cap) MCP proxy / gateway / observability + control plane.

Point an MCP client at MCProxy instead of an upstream MCP server. MCProxy forwards the traffic
and, in between, gives you visibility (live logged tool calls), control (block / allow / approve /
redact), safety (SSRF guard, tool-definition pinning, abuse limits, secret handling) and audit.

> Status: **Phase 1 (plan + scaffold) complete.** Monorepo, shared types, fake MCP upstream
> fixture (official SDK), and the proxy core skeleton (SSRF guard, transparent forwarding,
> health/ready endpoints, env validation, key-auth dev gate) are built, typechecked, linted and
> unit/integration-tested. See `docs/architecture.md` for the roadmap.

## Layout

```
packages/shared   zod schemas, JSON-RPC types, MCProxy error codes, config/retention consts, env validation
packages/fixtures fake MCP upstream (official @modelcontextprotocol/sdk) for tests + local dev
apps/proxy        proxy core + WS service (node:http + undici; SSRF guard; transparent forward)
docs/             architecture, DECISIONS, SECURITY, RUNBOOK
```

## Quick start (local)

```bash
npm install
cp .env.example .env            # fill values (local defaults are fine for proxy dev)
npm run build
npm run test                    # + integration: boots the fake upstream, drives it over HTTP
```

Run the pieces:

```bash
npm run dev -w packages/fixtures   # fake upstream on :9100
npm run dev -w apps/proxy          # proxy on :8787
```

Ad-hoc proxy URL (dev, with `ALLOW_HTTP_UPSTREAMS=1 ALLOW_LOCALHOST_UPSTREAMS=1`):
```
http://localhost:8787/mcp?url=<url-encoded upstream>&apiKey=dev-key
```

## Proxy URL shape (production target)
```
https://mcproxy.io/mcp?url=<encoded>&apiKey=<key>
https://mcproxy.io/mcp/<endpointId>   # saved endpoints (§5.4)
```
Header auth (`Authorization: Bearer` / `X-Api-Key`) is preferred and supported.

## Docs
- `docs/architecture.md` — architecture, data model, phases, external accounts.
- `docs/DECISIONS.md` — every non-obvious choice and why.
- `docs/SECURITY.md` — threat model, fail-open/closed policy, reporting.
- `docs/RUNBOOK.md` — deploy / rollback / incidents / backups.