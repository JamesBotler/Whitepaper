import { createMtlsClient, loadTlsConfigFromFiles } from '../src/index.js';
import type { AppRouter } from './server.js';

const tls = loadTlsConfigFromFiles({
  caFile: './examples/certs/ca.pem',
  certFile: './examples/certs/client.pem',
  keyFile: './examples/certs/client.key',
});

const { client } = createMtlsClient<AppRouter>({
  url: 'https://localhost:8443/trpc',
  tls,
});

const run = async () => {
  const health = await client.health.query();
  console.log('health:', health);

  const echoed = await client.echo.mutate({ message: 'hello mtls' });
  console.log('echo:', echoed);
};

run().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
