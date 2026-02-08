import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadTlsConfigFromFiles, parsePeerIdentity, isPeerAllowed } from '../src/tls.js';

const writeTmp = (name: string, content: string) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'transport-lib-'));
  const file = path.join(dir, name);
  fs.writeFileSync(file, content);
  return file;
};

test('loadTlsConfigFromFiles reads certs', () => {
  const caFile = writeTmp('ca.pem', 'CA');
  const certFile = writeTmp('cert.pem', 'CERT');
  const keyFile = writeTmp('key.pem', 'KEY');

  const tls = loadTlsConfigFromFiles({ caFile, certFile, keyFile });
  assert.equal(tls.ca.toString(), 'CA');
  assert.equal(tls.cert.toString(), 'CERT');
  assert.equal(tls.key.toString(), 'KEY');
});

test('parsePeerIdentity extracts SANs', () => {
  const peer = parsePeerIdentity({
    fingerprint256: 'AA:BB',
    serialNumber: '01',
    valid_from: 'now',
    valid_to: 'later',
    subject: { CN: 'engine' },
    issuer: { CN: 'ca' },
    subjectaltname: 'DNS:engine.local, URI:spiffe://jamesbotler/engine',
  } as any);

  assert.ok(peer);
  assert.equal(peer?.fingerprint256, 'AABB');
  assert.deepEqual(peer?.dnsNames, ['engine.local']);
  assert.deepEqual(peer?.spiffeIds, ['spiffe://jamesbotler/engine']);
});

test('isPeerAllowed enforces allowlist', () => {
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

  assert.equal(isPeerAllowed(peer, { commonNames: ['engine'] }), true);
  assert.equal(isPeerAllowed(peer, { commonNames: ['policy'] }), false);
  assert.equal(isPeerAllowed(peer, { spiffeIds: ['spiffe://jamesbotler/engine'] }), true);
  assert.equal(isPeerAllowed(peer, { spiffeIds: ['spiffe://jamesbotler/other'] }), false);
});
