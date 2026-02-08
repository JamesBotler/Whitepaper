import https from 'node:https';
import type tls from 'node:tls';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AnyRouter } from '@trpc/server';
import { nodeHTTPRequestHandler } from '@trpc/server/adapters/node-http';
import { getPeerIdentity, isPeerAllowed, type PeerAllowlist, type PeerIdentity, type TlsConfig } from './tls.js';

/**
 * Augmented request that carries the verified peer identity.
 * This lets downstream handlers and context builders bind authorization
 * decisions to a transport‑level identity.
 */
export type MtlsRequest = IncomingMessage & { mtls?: PeerIdentity };

/**
 * Context inputs for tRPC. `peer` is verified by the transport layer
 * and is always present when the handler runs.
 */
export type MtlsCreateContextOptions = {
  req: MtlsRequest;
  res: ServerResponse;
  peer: PeerIdentity;
};

/**
 * Context factory used by tRPC. Use this to attach peer identity
 * and request metadata to your procedures.
 */
export type MtlsCreateContextFn = (opts: MtlsCreateContextOptions) => unknown | Promise<unknown>;

export type MtlsServerOptions<TRouter extends AnyRouter> = {
  router: TRouter;
  createContext: MtlsCreateContextFn;
  tls: TlsConfig;
  /**
   * Required allowlist for client identities. This library is fail‑closed
   * by design to avoid accidental trust on the internal network.
   */
  allowlist: PeerAllowlist;
  trpcPath?: string;
  onError?: (opts: { error: unknown; req: MtlsRequest }) => void;
};

function assertAllowlist(allowlist: PeerAllowlist) {
  const hasEntries = Object.values(allowlist).some((value) => Array.isArray(value) && value.length > 0);
  if (!hasEntries) {
    throw new Error('mTLS allowlist must include at least one identity constraint');
  }
}

/**
 * Create an HTTPS server that enforces mTLS and peer allowlisting.
 *
 * Rationale: transport security alone is insufficient if any client
 * certificate is accepted. This wrapper requires an explicit allowlist
 * to ensure only approved service identities can connect.
 */
export function createMtlsServer<TRouter extends AnyRouter>(options: MtlsServerOptions<TRouter>) {
  assertAllowlist(options.allowlist);
  const handler = (req: IncomingMessage, res: ServerResponse) => {
    const rawPath = (req.url ?? '').split('?')[0];
    const basePath = options.trpcPath ?? '/trpc';
    if (!rawPath.startsWith(basePath)) {
      res.writeHead(404);
      res.end('not found');
      return;
    }

    const trpcPath = rawPath.slice(basePath.length).replace(/^\/+/, '');
    if (!trpcPath) {
      res.writeHead(404);
      res.end('missing procedure path');
      return;
    }

    return nodeHTTPRequestHandler({
      req,
      res,
      path: trpcPath,
      router: options.router,
      createContext: ({ req, res }) =>
        options.createContext({
          req: req as MtlsRequest,
          res,
          peer: (req as MtlsRequest).mtls as PeerIdentity,
        }),
      onError: options.onError
        ? ({ error, req }) => options.onError?.({ error, req: req as MtlsRequest })
        : undefined,
    });
  };

  const tlsOptions: tls.TlsOptions = {
    ca: options.tls.ca,
    cert: options.tls.cert,
    key: options.tls.key,
    minVersion: options.tls.minVersion ?? 'TLSv1.2',
    requestCert: true,
    rejectUnauthorized: options.tls.rejectUnauthorized ?? true,
  };

  const server = https.createServer(tlsOptions, (req, res) => {
    const peer = getPeerIdentity(req.socket as tls.TLSSocket);
    if (!peer) {
      res.writeHead(401);
      res.end('client certificate required');
      return;
    }

    if (!isPeerAllowed(peer, options.allowlist)) {
      res.writeHead(403);
      res.end('client certificate not allowed');
      return;
    }

    (req as MtlsRequest).mtls = peer;
    handler(req, res);
  });

  return server;
}

/**
 * Convenience helper to obtain the verified peer identity from a request.
 */
export function getPeerFromRequest(req: IncomingMessage): PeerIdentity | null {
  const existing = (req as MtlsRequest).mtls;
  if (existing) {
    return existing;
  }
  const socket = req.socket as tls.TLSSocket;
  return getPeerIdentity(socket);
}
