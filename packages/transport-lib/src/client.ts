import { Agent, fetch as undiciFetch } from 'undici';
import { createTRPCProxyClient, httpBatchLink, type HTTPBatchLinkOptions } from '@trpc/client';
import type { AnyRouter } from '@trpc/server';
import type { TlsConfig } from './tls.js';

/**
 * Options for an mTLS‑enabled tRPC client.
 */
export type MtlsClientOptions = {
  url: string;
  tls: TlsConfig;
  headers?: HTTPBatchLinkOptions['headers'];
};

type MtlsFetch = {
  fetch: HTTPBatchLinkOptions['fetch'];
  agent: Agent;
};

/**
 * Create an undici fetch bound to a client certificate.
 * Use this for service‑to‑service calls where mTLS is mandatory.
 */
function createMtlsFetch(tls: TlsConfig): MtlsFetch {
  const agent = new Agent({
    connect: {
      ca: tls.ca,
      cert: tls.cert,
      key: tls.key,
      minVersion: tls.minVersion ?? 'TLSv1.2',
      rejectUnauthorized: tls.rejectUnauthorized ?? true,
      servername: tls.servername,
    },
  });

  const fetch: HTTPBatchLinkOptions['fetch'] = (input, init) => {
    return undiciFetch(input as any, {
      ...(init as any),
      dispatcher: agent,
    }) as any;
  };

  return { fetch, agent };
}

/**
 * Create a tRPC batch link that uses mTLS.
 */
function createMtlsBatchLink<TRouter extends AnyRouter>(options: MtlsClientOptions) {
  const { fetch, agent } = createMtlsFetch(options.tls);
  const link = httpBatchLink<TRouter>({
    url: options.url,
    headers: options.headers,
    fetch,
  });
  return { link, agent };
}

/**
 * Convenience wrapper that returns a typed tRPC proxy client.
 */
export function createMtlsClient<TRouter extends AnyRouter>(options: MtlsClientOptions) {
  const { link, agent } = createMtlsBatchLink<TRouter>(options);
  const client = createTRPCProxyClient<TRouter>({ links: [link] } as any);

  return { client, agent };
}
