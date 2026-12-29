import { EnvValidationError } from '@mcproxy/shared';
import { createDb, getUserPolicy, getEndpoint } from '@mcproxy/db';
import { loadProxyConfig as loadProxy } from './env.js';
import { createProxyServer } from './server.js';
import { createKeyAuthenticator } from './auth.js';
import { createLogBuffer } from './logger.js';

// Boot: validate env (fail fast), wire DB-backed deps, start proxy, graceful shutdown.
export async function start() {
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

  if (process.env.NODE_ENV === 'production' && !config.databaseUrl) {
    console.error('[proxy] DATABASE_URL is required in production (key auth + logging).');
    process.exit(1);
  }
  if (!config.databaseUrl) {
    console.error('[proxy] DATABASE_URL is required for key auth + tool logging.');
    process.exit(1);
  }

  const { db, close: closeDb } = createDb(config.databaseUrl);
  const authenticator = createKeyAuthenticator(db, { pepper: config.keyHashPepper });
  const log = createLogBuffer(db);

  const deps = {
    authenticateKey: authenticator.authenticate,
    log,
    getUserPolicy: (userId: string) => getUserPolicy(db, userId),
    getEndpoint: (userId: string, endpointId: string) => getEndpoint(db, userId, endpointId),
    encryptionKey: config.encryptionKey,
    dbProbe: async () => {
      await db.execute('select 1');
      return true;
    },
  };

  const { server, listen, close } = createProxyServer(config, deps);
  const shutdown = (sig: string) => {
    console.log(`[proxy] received ${sig}, draining`);
    log.stop();
    Promise.all([close(), closeDb()])
      .then(() => process.exit(0))
      .catch(() => process.exit(1));
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));

  await listen();
  console.log(`[proxy] listening on :${config.proxyPort} (ws :${config.wsPort} wired in Phase 4)`);
  return { server, close, closeDb, deps, authenticator, log };
}

if (process.argv[1] && import.meta.url === `file://${process.argv[1]}`) {
  start().catch((err) => {
    console.error('[proxy] startup error:', err);
    process.exit(1);
  });
}