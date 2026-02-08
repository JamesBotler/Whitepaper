import { initTRPC } from '@trpc/server';
import { z } from 'zod';
import { createMtlsServer, loadTlsConfigFromFiles } from '../src/index.js';

type Context = {
  peer: {
    fingerprint256: string;
  } | null;
};

const t = initTRPC.context<Context>().create();

const appRouter = t.router({
  health: t.procedure.query(() => ({ ok: true })),
  echo: t.procedure
    .input(z.object({ message: z.string().min(1) }).strict())
    .mutation(({ input, ctx }) => ({
      message: input.message,
      peerFingerprint: ctx.peer?.fingerprint256 ?? null,
    })),
});

export type AppRouter = typeof appRouter;

const tls = loadTlsConfigFromFiles({
  caFile: './examples/certs/ca.pem',
  certFile: './examples/certs/server.pem',
  keyFile: './examples/certs/server.key',
});

const server = createMtlsServer({
  router: appRouter,
  tls,
  allowlist: {
    spiffeIds: ['spiffe://jamesbotler/engine'],
  },
  createContext: ({ peer }) => ({ peer }),
});

server.listen(8443, () => {
  console.log('mTLS tRPC server listening on https://localhost:8443');
});
