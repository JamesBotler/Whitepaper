# transport-lib

Minimal helpers to run tRPC over HTTPS with mutual TLS. The server **requires an allowlist** and fails closed if none is provided.

## Contents

- `src/` core helpers
- `examples/` minimal server + client
- `docs/` usage + security notes

## Server

```ts
import { createMtlsServer, loadTlsConfigFromFiles } from 'transport-lib';
import { appRouter } from './router';

const tls = loadTlsConfigFromFiles({
  caFile: '/etc/mtls/ca.pem',
  certFile: '/etc/mtls/server.pem',
  keyFile: '/etc/mtls/server.key',
});

const server = createMtlsServer({
  router: appRouter,
  tls,
  allowlist: {
    spiffeIds: ['spiffe://jamesbotler/engine'],
  },
  createContext: ({ req, peer }) => ({
    peer,
    requestId: req.headers['x-request-id'],
  }),
});

server.listen(8443);
```

## Client

```ts
import { createMtlsClient, loadTlsConfigFromFiles } from 'transport-lib';
import type { AppRouter } from './router';

const tls = loadTlsConfigFromFiles({
  caFile: '/etc/mtls/ca.pem',
  certFile: '/etc/mtls/client.pem',
  keyFile: '/etc/mtls/client.key',
});

const { client } = createMtlsClient<AppRouter>({
  url: 'https://localhost:8443/trpc',
  tls,
});

const result = await client.health.query();
```

## Examples

See `examples/README.md` for a local demo.

## Docs

- `docs/usage.md`
- `docs/security.md`
