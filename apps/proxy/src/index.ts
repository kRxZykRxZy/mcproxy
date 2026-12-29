import { EnvValidationError } from '@mcproxy/shared';
import { loadProxyConfig as loadProxy } from './env.js';
import { createProxyServer } from './server.js';

// Boot: validate env (fail fast), start proxy, wire graceful shutdown.
export function start() {
  let config;
  try {
    config = loadProxy();
  } catch (err) {
    if (err instanceof EnvValidationError) {
      console.error(`[proxy] boot failed, invalid environment:\n  - ${err.problems.join('\n  - ')}`);
      process.exit(1);
    }
    throw err;
  }

  if (process.env.NODE_ENV === 'production' && config.requireKeyAuth && config.allowedKeys.length > 0) {
    console.error('[proxy] PROXY_ALLOWED_KEYS must be empty in production; real key auth is wired via the DB in a later phase.');
    process.exit(1);
  }

  const { server, listen, close } = createProxyServer(config);
  const shutdown = (sig: string) => {
    console.log(`[proxy] received ${sig}, draining`);
    // Phase 3: graceful drain of in-flight tool calls + WS close before exit.
    close().then(() => process.exit(0)).catch(() => process.exit(1));
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  return listen().then(() => {
    console.log(`[proxy] listening on :${config.proxyPort} (ws :${config.wsPort} wired in Phase 4)`);
    return { close, server };
  });
}

if (process.argv[1] && import.meta.url === `file://${process.argv[1]}`) {
  start().catch((err) => {
    console.error('[proxy] startup error:', err);
    process.exit(1);
  });
}