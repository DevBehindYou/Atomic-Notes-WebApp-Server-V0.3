import { createHash, createHmac, randomBytes } from 'node:crypto';
import type { EnvironmentSource } from '../browser-sessions/config.js';

export interface BrowserGatewayOptions {
  readonly fetch?: typeof fetch;
  readonly allowInsecureLoopback?: boolean;
}

export type ForwardBrowserRequest = (
  target: string,
  method: 'GET' | 'POST',
  credentials?: { token?: string; binding?: string },
  body?: Uint8Array<ArrayBuffer>,
  contentType?: string,
) => Promise<Response>;

function readOrigin(value: string | undefined, allowInsecureLoopback = false): URL | undefined {
  if (value === undefined) return undefined;
  const url = URL.parse(value);
  if (url === null || (value !== url.origin && value !== `${url.origin}/`)) return undefined;
  const testLoopback = allowInsecureLoopback && url.protocol === 'http:'
    && ['127.0.0.1', '[::1]', 'localhost'].includes(url.hostname);
  return url.protocol === 'https:' || testLoopback ? url : undefined;
}

export function readBrowserGateway(env: EnvironmentSource, options: BrowserGatewayOptions = {}) {
  if (env.ATOMIC_BROWSER_ENABLED !== 'true') return { state: 'disabled' } as const;
  const origin = readOrigin(env.ATOMIC_BROWSER_ORIGIN);
  const upstream = readOrigin(env.ATOMIC_APP_SERVER_URL, options.allowInsecureLoopback);
  const keyHex = env.ATOMIC_BROWSER_DELEGATION_KEY ?? '';
  if (origin === undefined || env.ATOMIC_BROWSER_ORIGIN !== origin.origin
      || upstream === undefined || !/^[a-fA-F0-9]{64}$/.test(keyHex)) {
    return { state: 'misconfigured' } as const;
  }

  const key = Buffer.from(keyHex, 'hex');
  const transport = options.fetch ?? fetch;
  const forward: ForwardBrowserRequest = (target, method, { token, binding } = {}, body, contentType) => {
    const url = new URL(target, upstream);
    const timestamp = String(Date.now());
    const nonce = randomBytes(16).toString('hex');
    const bodyHash = createHash('sha256').update(body ?? '').digest('hex');
    const canonical = [timestamp, nonce, method, url.pathname + url.search, bodyHash, token ?? '', binding ?? ''].join('\n');
    const signature = createHmac('sha256', key).update(canonical, 'utf8').digest('hex');
    const headers = new Headers({
      Accept: 'application/json',
      'X-Atomic-Timestamp': timestamp,
      'X-Atomic-Nonce': nonce,
      'X-Atomic-Signature': signature,
    });
    if (token !== undefined) headers.set('Authorization', `Bearer ${token}`);
    if (binding !== undefined) headers.set('X-Atomic-Browser-Binding', binding);
    if (contentType !== undefined) headers.set('Content-Type', contentType);

    return transport(url, {
      method,
      headers,
      ...(body === undefined ? {} : { body }),
      cache: 'no-store',
      redirect: 'error',
      signal: AbortSignal.timeout(url.pathname.startsWith('/api/browser/notes/') ? 60_000 : 10_000),
    });
  };

  return { state: 'enabled', origin: origin.origin, forward } as const;
}
