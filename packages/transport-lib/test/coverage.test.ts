import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { initTRPC } from '@trpc/server';
import { Agent, fetch as undiciFetch } from 'undici';
import {
  createMtlsClient,
  createMtlsServer,
  loadTlsConfigFromFiles,
  parsePeerIdentity,
  isPeerAllowed,
  getPeerFromRequest,
} from '../src/index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const fixturesDir = path.join(__dirname, 'fixtures');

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

const createMtlsFetch = () => {
  const agent = new Agent({
    connect: {
      ca: tlsClient.ca,
      cert: tlsClient.cert,
      key: tlsClient.key,
      minVersion: tlsClient.minVersion ?? 'TLSv1.2',
      rejectUnauthorized: tlsClient.rejectUnauthorized ?? true,
      servername: tlsClient.servername,
    },
  });

  const fetch = (input: string) => undiciFetch(input, { dispatcher: agent });
  return { fetch, agent };
};

const createPlainFetch = () => {
  const agent = new Agent({
    connect: {
      ca: tlsClient.ca,
      minVersion: tlsClient.minVersion ?? 'TLSv1.2',
      rejectUnauthorized: false,
      servername: tlsClient.servername,
    },
  });

  const fetch = (input: string) => undiciFetch(input, { dispatcher: agent });
  return { fetch, agent };
};

test('createMtlsServer rejects empty allowlist', () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  assert.throws(() =>
    createMtlsServer({
      router: appRouter,
      tls: tlsServer,
      allowlist: {},
      createContext: () => ({}),
    })
  );
});

test('server returns 404 when path does not match base path', async () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: { commonNames: ['engine'] },
    createContext: () => ({}),
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { fetch, agent } = createMtlsFetch();
  const response = await fetch(`https://localhost:${address.port}/bad-path`);
  assert.equal(response.status, 404);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  await agent.close();
});

test('server returns 404 when procedure path is missing', async () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: { commonNames: ['engine'] },
    createContext: () => ({}),
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { fetch, agent } = createMtlsFetch();
  const response = await fetch(`https://localhost:${address.port}/trpc`);
  assert.equal(response.status, 404);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  await agent.close();
});

test('server handles requests without url', () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: { commonNames: ['engine'] },
    createContext: () => ({}),
  });

  const listener = server.listeners('request')[0] as (req: any, res: any) => void;
  let statusCode = 0;
  let body = '';
  const res = {
    writeHead(code: number) {
      statusCode = code;
    },
    end(chunk?: string) {
      body = chunk ?? '';
    },
  };

  const req = {
    url: undefined,
    socket: {
      getPeerCertificate: () => ({
        fingerprint256: 'AA:BB',
        serialNumber: '01',
        valid_from: 'now',
        valid_to: 'later',
        subject: { CN: 'engine' },
        issuer: { CN: 'ca' },
        subjectaltname: 'DNS:engine.local',
      }),
    },
  };

  listener(req, res);
  assert.equal(statusCode, 404);
  assert.equal(body, 'not found');
});

test('server returns 401 when client cert is missing', async () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  const server = createMtlsServer({
    router: appRouter,
    tls: {
      ...tlsServer,
      rejectUnauthorized: false,
    },
    allowlist: { commonNames: ['engine'] },
    createContext: () => ({}),
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { fetch, agent } = createPlainFetch();
  const response = await fetch(`https://localhost:${address.port}/trpc/ping`);
  assert.equal(response.status, 401);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  await agent.close();
});

test('server returns 403 when client is not allowlisted', async () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: { commonNames: ['policy'] },
    createContext: () => ({}),
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { fetch, agent } = createMtlsFetch();
  const response = await fetch(`https://localhost:${address.port}/trpc/ping`);
  assert.equal(response.status, 403);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  await agent.close();
});

test('onError handler is invoked for unknown procedure', async () => {
  const t = initTRPC.create();
  const appRouter = t.router({ ping: t.procedure.query(() => 'pong') });

  let called = false;

  const server = createMtlsServer({
    router: appRouter,
    tls: tlsServer,
    allowlist: { commonNames: ['engine'] },
    createContext: () => ({}),
    onError: () => {
      called = true;
    },
  });

  await new Promise<void>((resolve) => server.listen(0, resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');

  const { client, agent } = createMtlsClient<typeof appRouter>({
    url: `https://localhost:${address.port}/trpc`,
    tls: tlsClient,
  });

  await assert.rejects(async () => (client as any).missing.query());
  assert.equal(called, true);

  await new Promise<void>((resolve) => server.close(() => resolve()));
  await agent.close();
});

test('getPeerFromRequest prefers existing peer', () => {
  const req = { mtls: { fingerprint256: 'AABB' } } as any;
  const peer = getPeerFromRequest(req);
  assert.equal(peer?.fingerprint256, 'AABB');
});

test('getPeerFromRequest falls back to socket certificate', () => {
  const req = {
    socket: {
      getPeerCertificate: () => ({
        fingerprint256: 'AA:BB',
        serialNumber: '01',
        valid_from: 'now',
        valid_to: 'later',
        subject: { CN: 'engine' },
        issuer: { CN: 'ca' },
        subjectaltname: 'DNS:engine.local',
      }),
    },
  } as any;

  const peer = getPeerFromRequest(req);
  assert.equal(peer?.fingerprint256, 'AABB');
});

test('isPeerAllowed returns true when no allowlist supplied', () => {
  const peer = {
    fingerprint256: 'AABB',
    serialNumber: '01',
    validFrom: 'now',
    validTo: 'later',
    subject: { CN: 'engine' },
    issuer: { CN: 'ca' },
    dnsNames: ['engine.local'],
    uriNames: ['spiffe://jamesbotler/engine'],
    spiffeIds: ['spiffe://jamesbotler/engine'],
  };

  assert.equal(isPeerAllowed(peer, undefined), true);
});

test('isPeerAllowed checks fingerprint, dns, uri and commonName allowlists', () => {
  const peer = {
    fingerprint256: 'AABB',
    serialNumber: '01',
    validFrom: 'now',
    validTo: 'later',
    subject: { CN: 'engine' },
    issuer: { CN: 'ca' },
    dnsNames: ['engine.local'],
    uriNames: ['spiffe://jamesbotler/engine'],
    spiffeIds: ['spiffe://jamesbotler/engine'],
  };

  assert.equal(isPeerAllowed(peer, { fingerprints256: ['AABB'] }), true);
  assert.equal(isPeerAllowed(peer, { fingerprints256: ['CCDD'] }), false);
  assert.equal(isPeerAllowed(peer, { dnsNames: ['engine.local'] }), true);
  assert.equal(isPeerAllowed(peer, { dnsNames: ['other.local'] }), false);
  assert.equal(isPeerAllowed(peer, { uriNames: ['spiffe://jamesbotler/engine'] }), true);
  assert.equal(isPeerAllowed(peer, { uriNames: ['spiffe://jamesbotler/other'] }), false);
  assert.equal(isPeerAllowed(peer, { commonNames: ['engine'] }), true);

  const peerWithoutSubject = { ...peer, subject: undefined };
  assert.equal(isPeerAllowed(peerWithoutSubject, { commonNames: ['engine'] }), false);
});

test('loadTlsConfigFromFiles handles multiple CA files', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'transport-lib-ca-'));
  const caA = path.join(dir, 'caA.pem');
  const caB = path.join(dir, 'caB.pem');
  const cert = path.join(dir, 'cert.pem');
  const key = path.join(dir, 'key.pem');

  fs.writeFileSync(caA, 'CA-A');
  fs.writeFileSync(caB, 'CA-B');
  fs.writeFileSync(cert, 'CERT');
  fs.writeFileSync(key, 'KEY');

  const tls = loadTlsConfigFromFiles({
    caFile: [caA, caB],
    certFile: cert,
    keyFile: key,
  });

  assert.ok(Array.isArray(tls.ca));
  assert.equal((tls.ca as Buffer[]).length, 2);
});

test('parsePeerIdentity uses defaults for missing fields', () => {
  const peer = parsePeerIdentity({
    subject: undefined,
    issuer: undefined,
  } as any);

  assert.ok(peer);
  assert.equal(peer?.fingerprint256, '');
  assert.equal(peer?.serialNumber, '');
  assert.equal(peer?.validFrom, '');
  assert.equal(peer?.validTo, '');
});

test('parsePeerIdentity returns null for empty certificate', () => {
  const peer = parsePeerIdentity({} as any);
  assert.equal(peer, null);
});
