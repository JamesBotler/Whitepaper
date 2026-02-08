import { test } from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initTRPC } from '@trpc/server';
import { createMtlsClient, createMtlsServer, loadTlsConfigFromFiles } from '../src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const fixturesDir = path.join(__dirname, 'fixtures');

test('mTLS server/client roundtrip with allowlist', async () => {
  const tlsServer = loadTlsConfigFromFiles({
    caFile: path.join(fixturesDir, 'ca.pem'),
    certFile: path.join(fixturesDir, 'server.pem'),
    keyFile: path.join(fixturesDir, 'server.key'),
  });

  const tlsClient = {
    ...loadTlsConfigFromFiles({
      caFile: path.join(fixturesDir, 'ca.pem'),
      certFile: path.join(fixturesDir, 'client.pem'),
      keyFile: path.join(fixturesDir, 'client.key'),
    }),
    servername: 'localhost',
  };

  const t = initTRPC.context<{ peer: unknown | null }>().create();
  const appRouter = t.router({
    health: t.procedure.query(({ ctx }) => ({ ok: true, peer: ctx.peer })),
  });

  type AppRouter = typeof appRouter;

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: {
      commonNames: ['engine'],
    },
    createContext: ({ peer }) => ({ peer }),
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { client, agent } = createMtlsClient<AppRouter>({
    url: `https://localhost:${address.port}/trpc`,
    tls: tlsClient,
  });

  const result = await client.health.query();
  assert.equal(result.ok, true);
  assert.ok(result.peer);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  if ('close' in agent) {
    await (agent as { close: () => Promise<void> }).close();
  }
});
