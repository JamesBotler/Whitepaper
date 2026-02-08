import fs from 'node:fs';
import tls from 'node:tls';

/**
 * TLS material used for mTLS connections.
 * Keep keys on disk with strict permissions and load into memory at startup.
 */
export type TlsConfig = {
  ca: Buffer | Buffer[];
  cert: Buffer;
  key: Buffer;
  minVersion?: tls.SecureVersion;
  rejectUnauthorized?: boolean;
  servername?: string;
};

/**
 * File‑based TLS config for convenience when running on servers.
 */
export type TlsFileConfig = {
  caFile: string | string[];
  certFile: string;
  keyFile: string;
  minVersion?: tls.SecureVersion;
  servername?: string;
  rejectUnauthorized?: boolean;
};

/**
 * Load TLS material from PEM files. This is a safe default for
 * container deployments and avoids hard‑coding secrets in code.
 */
export function loadTlsConfigFromFiles(config: TlsFileConfig): TlsConfig {
  const caFiles = Array.isArray(config.caFile) ? config.caFile : [config.caFile];
  const ca = caFiles.map((file) => fs.readFileSync(file));
  return {
    ca: ca.length === 1 ? ca[0] : ca,
    cert: fs.readFileSync(config.certFile),
    key: fs.readFileSync(config.keyFile),
    minVersion: config.minVersion,
    rejectUnauthorized: config.rejectUnauthorized,
    servername: config.servername,
  };
}

export type PeerIdentity = {
  fingerprint256: string;
  serialNumber: string;
  validFrom: string;
  validTo: string;
  subject: tls.PeerCertificate['subject'];
  issuer: tls.PeerCertificate['issuer'];
  dnsNames: string[];
  uriNames: string[];
  spiffeIds: string[];
};

/**
 * Allowlist fields used to restrict which peers may connect.
 * Provide at least one field to avoid broad trust.
 */
export type PeerAllowlist = {
  fingerprints256?: string[];
  commonNames?: string[];
  dnsNames?: string[];
  uriNames?: string[];
  spiffeIds?: string[];
};

function normalizeFingerprint(value: string): string {
  return value.replace(/:/g, '').toUpperCase();
}

function parseAltNames(subjectAltName?: string): { dns: string[]; uri: string[]; spiffe: string[] } {
  if (!subjectAltName) {
    return { dns: [], uri: [], spiffe: [] };
  }
  const parts = subjectAltName
    .split(',')
    .map((part) => part.trim())
    .filter(Boolean);

  const dns: string[] = [];
  const uri: string[] = [];
  const spiffe: string[] = [];

  for (const part of parts) {
    if (part.startsWith('DNS:')) {
      dns.push(part.slice(4));
      continue;
    }
    if (part.startsWith('URI:')) {
      const value = part.slice(4);
      uri.push(value);
      if (value.startsWith('spiffe://')) {
        spiffe.push(value);
      }
    }
  }

  return { dns, uri, spiffe };
}

/**
 * Extract a stable peer identity from the TLS certificate.
 * The result can be used for allowlisting and audit logs.
 */
export function parsePeerIdentity(peer: tls.PeerCertificate): PeerIdentity | null {
  if (!peer || Object.keys(peer).length === 0) {
    return null;
  }

  const altNames = parseAltNames(peer.subjectaltname);
  return {
    fingerprint256: normalizeFingerprint(peer.fingerprint256 ?? ''),
    serialNumber: peer.serialNumber ?? '',
    validFrom: peer.valid_from ?? '',
    validTo: peer.valid_to ?? '',
    subject: peer.subject,
    issuer: peer.issuer,
    dnsNames: altNames.dns,
    uriNames: altNames.uri,
    spiffeIds: altNames.spiffe,
  };
}

/**
 * Convenience helper for retrieving the peer identity from a socket.
 */
export function getPeerIdentity(socket: tls.TLSSocket): PeerIdentity | null {
  return parsePeerIdentity(socket.getPeerCertificate(true));
}

/**
 * Evaluate whether the peer identity matches the allowlist.
 * Rationale: even with mTLS, you must explicitly bind allowed identities.
 */
export function isPeerAllowed(peer: PeerIdentity, allowlist?: PeerAllowlist): boolean {
  if (!allowlist) {
    return true;
  }

  if (allowlist.fingerprints256 && allowlist.fingerprints256.length > 0) {
    const allowed = allowlist.fingerprints256.map(normalizeFingerprint);
    if (!allowed.includes(peer.fingerprint256)) {
      return false;
    }
  }

  if (allowlist.commonNames && allowlist.commonNames.length > 0) {
    const cn = peer.subject?.CN ?? '';
    if (!allowlist.commonNames.includes(cn)) {
      return false;
    }
  }

  if (allowlist.dnsNames && allowlist.dnsNames.length > 0) {
    const matched = peer.dnsNames.some((name) => allowlist.dnsNames?.includes(name));
    if (!matched) {
      return false;
    }
  }

  if (allowlist.uriNames && allowlist.uriNames.length > 0) {
    const matched = peer.uriNames.some((name) => allowlist.uriNames?.includes(name));
    if (!matched) {
      return false;
    }
  }

  if (allowlist.spiffeIds && allowlist.spiffeIds.length > 0) {
    const matched = peer.spiffeIds.some((name) => allowlist.spiffeIds?.includes(name));
    if (!matched) {
      return false;
    }
  }

  return true;
}
