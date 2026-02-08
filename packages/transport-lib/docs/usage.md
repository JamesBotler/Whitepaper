# Usage

This package provides small helpers to run tRPC over HTTPS with mutual TLS.

## Server

- Enforces client certificate presence.
- **Allowlist is required** (fail‑closed) based on fingerprint, CN, DNS, URI, or SPIFFE ID.
- Injects the peer identity into `req.mtls` for context building.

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
  createContext: ({ peer }) => ({ peer }),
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

const health = await client.health.query();
```
