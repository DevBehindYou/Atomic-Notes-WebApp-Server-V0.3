import { randomBytes } from 'node:crypto';
import type { Context, Hono } from 'hono';
import type { StatusCode } from 'hono/utils/http-status';
import type { EnvironmentSource } from '../browser-sessions/config.js';
import { readBoundedStreamBytes, readBoundedStreamUtf8 } from '../http/bounded-body.js';
import { claimRewardId, rewardList, rewardReceipt, validRedemption } from './rewards.js';
import { readBrowserGateway, type BrowserGatewayOptions } from './upstream.js';

const ROUTES = {
  '/api/browser/session': 'GET',
  '/api/browser/login': 'POST',
  '/api/browser/finish': 'GET',
  '/api/browser/logout': 'POST',
  '/api/browser/notes/pull': 'GET',
  '/api/browser/notes/push': 'POST',
  '/api/browser/rewards': 'GET',
  '/api/browser/rewards/claim': 'POST',
  '/api/browser/rewards/redeem': 'POST',
} as const;

const LOGIN_COOKIE = '__Host-atomic_login';
const SESSION_COOKIE = '__Host-atomic_browser';
const OPAQUE = /^[A-Za-z0-9_-]{43}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/i;
const JSON_MEDIA_TYPE = /^application\/json\s*(;|$)/i;
// Match the Central Server's request cap, including for chunked uploads.
const MAX_BODY_BYTES = 4 * 1024 * 1024;
const MAX_CONTROL_RESPONSE_BYTES = 8192;
const MAX_PUSH_REFUSAL_BYTES = 512;
const MAX_SYNC_RETRY_SECONDS = 7 * 24 * 60 * 60;
const MAX_QUOTA_RETRY_SECONDS = 15 * 60;

const unavailable = (context: Context) => context.json({ error: 'browser_unavailable' }, 503);

function readCookie(header: string | undefined, name: string): string | undefined {
  const values = header?.split(';').map((part) => part.trim())
    .filter((part) => part.startsWith(`${name}=`));
  const value = values?.length === 1 ? values[0]?.slice(name.length + 1) : undefined;
  return value !== undefined && OPAQUE.test(value) ? value : undefined;
}

function setCookie(context: Context, name: string, value: string, maxAge: number): void {
  context.header('Set-Cookie', `${name}=${value}; Path=/; Max-Age=${maxAge}; HttpOnly; Secure; SameSite=Lax`, { append: true });
}

function finishRedirect(context: Context, error?: 'login_expired' | 'login_unavailable'): Response {
  return context.redirect(error === undefined ? '/' : `/?error=${error}`, 303);
}

function oneParam(url: URL, name: string, pattern: RegExp): boolean {
  const [value, duplicate] = url.searchParams.getAll(name);
  return value !== undefined && duplicate === undefined && pattern.test(value);
}

// A browser can discard its pending upload on this 409. Only the Server's
// complete quota receipt makes that safe, including on request ID replay.
function validPushConflict(bytes: Uint8Array): boolean {
  const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  const data: Record<string, unknown> = JSON.parse(text);
  if (!data || typeof data.error !== 'string') return false;
  if (data.error !== 'note_limit_reached') return !Object.hasOwn(data, 'noRowsCommitted');

  const { limit, availableSlots } = data;
  if (Object.keys(data).length !== 4 || data.noRowsCommitted !== true
      || typeof limit !== 'number' || !Number.isSafeInteger(limit) || limit <= 0
      || typeof availableSlots !== 'number' || !Number.isSafeInteger(availableSlots)
      || availableSlots < 0 || availableSlots > limit) return false;

  // None of these four fields contains whitespace. Round-trip only for
  // comparison to catch duplicate keys and silently rounded numeric tokens.
  return text.replace(/[ \t\r\n]/g, '') === JSON.stringify(data);
}

// Inspect only a small copy. Even an oversized or malformed 429 must keep
// its original wire bytes.
async function uploadRetryAfter(response: Response): Promise<string | undefined> {
  const hint = response.headers.get('Retry-After');
  if (!hint || !/^[1-9]\d{0,5}$/.test(hint)) return;
  const seconds = Number(hint);
  if (seconds > MAX_SYNC_RETRY_SECONDS) return;
  const reader = response.clone().body?.getReader();
  if (!reader) return;
  const bytes = Buffer.alloc(MAX_PUSH_REFUSAL_BYTES);
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) {
        // Cancelling one tee branch can wait for the browser to drain the other.
        void reader.cancel().catch(() => undefined);
        return;
      }
      bytes.set(value, size);
      size += value.length;
    }
  } finally {
    reader.releaseLock();
  }

  // Only the two Server fields, in either order. Reject duplicate keys and
  // non-integer encodings that JSON.parse alone would silently normalize.
  const body = bytes.toString('utf8', 0, size).replace(/[ \t\r\n]*([{}:,])[ \t\r\n]*/g, '$1');
  const matches = (error: string) => body === JSON.stringify({ error, retry_after_seconds: seconds })
    || body === JSON.stringify({ retry_after_seconds: seconds, error });
  if (matches('sync_cooldown') || (seconds <= MAX_QUOTA_RETRY_SECONDS && matches('quota_refusal_rate_limited'))) {
    return hint;
  }
}

async function readControlResponse(
  response: Response, expectedStatus = 200, maxBytes = MAX_CONTROL_RESPONSE_BYTES,
): Promise<Record<string, unknown> | undefined> {
  if (response.status !== expectedStatus || !JSON_MEDIA_TYPE.test(response.headers.get('Content-Type') ?? '')) {
    await response.body?.cancel();
    return undefined;
  }
  const text = await readBoundedStreamUtf8(response.body, maxBytes);
  if (text === undefined) return undefined;
  const data: unknown = JSON.parse(text);
  return typeof data === 'object' && data !== null && !Array.isArray(data)
    ? data as Record<string, unknown> : undefined;
}

function googleAuthUrl(value: unknown): value is string {
  if (typeof value !== 'string') return false;
  const url = URL.parse(value);
  return url !== null && url.origin === 'https://accounts.google.com'
    && url.pathname === '/o/oauth2/v2/auth' && url.username === '' && url.password === ''
    && !value.includes('#') && url.searchParams.get('response_type') === 'code'
    && !['code', 'token', 'access_token', 'id_token', 'refresh_token'].some((name) => url.searchParams.has(name));
}

export function registerBrowserGateway(app: Hono, env: EnvironmentSource, options?: BrowserGatewayOptions): void {
  const gateway = readBrowserGateway(env, options);

  app.get('/api/ready', async (context) => {
    if (gateway.state === 'enabled') {
      try {
        const health = await readControlResponse(await gateway.forward('/api/browser/ready', 'GET'));
        if (health?.status === 'ok') return context.json({ status: 'ok', service: 'atomic-notes-webapp-server' });
      } catch {
        // Report dependency state without disclosing transport or configuration details.
      }
    }
    return context.json({
      status: 'not_ready',
      service: 'atomic-notes-webapp-server',
      browser_session: 'unimplemented',
      appserver_delegation: 'unimplemented',
    }, 503);
  });

  if (gateway.state === 'disabled') return;
  for (const [path, method] of Object.entries(ROUTES)) {
    app.all(path, async (context) => {
      context.header('Referrer-Policy', 'no-referrer');
      const request = context.req.raw;
      const url = new URL(request.url);
      if (url.pathname !== path) return context.json({ error: 'not_found' }, 404);
      if (request.method !== method) {
        context.header('Allow', method);
        return context.json({ error: 'method_not_allowed' }, 405);
      }
      if (gateway.state !== 'enabled') return unavailable(context);

      const finish = path === '/api/browser/finish';
      const origin = request.headers.get('Origin');
      const site = request.headers.get('Sec-Fetch-Site');
      // The central OAuth callback returns through a top-level cross-site navigation.
      const finishNavigation = finish && origin === null && request.headers.get('Sec-Fetch-Mode') === 'navigate'
        && request.headers.get('Sec-Fetch-Dest') === 'document';
      if ((origin !== null && origin !== gateway.origin)
          || (site !== null && site !== 'same-origin' && !finishNavigation)
          || (method === 'POST' && (origin !== gateway.origin || request.headers.get('X-Atomic-Client') !== 'web'))) {
        return context.json({ error: 'origin_rejected' }, 403);
      }

      const login = path === '/api/browser/login';
      const logout = path === '/api/browser/logout';
      const notes = path === '/api/browser/notes/pull' || path === '/api/browser/notes/push';
      const claim = path === '/api/browser/rewards/claim';
      const redeem = path === '/api/browser/rewards/redeem';
      const rewards = path === '/api/browser/rewards' || claim || redeem;
      if (((notes || logout || rewards) && !oneParam(url, 'owner', UUID))
          || (rewards && url.searchParams.size !== 1)) {
        return context.json({ error: 'invalid_owner' }, 400);
      }
      const cookies = request.headers.get('Cookie') ?? undefined;
      const token = login || finish ? undefined : readCookie(cookies, SESSION_COOKIE);
      const binding = login ? randomBytes(32).toString('base64url') : readCookie(cookies, LOGIN_COOKIE);
      if (finish && (binding === undefined || !oneParam(url, 'ticket', OPAQUE))) {
        return finishRedirect(context, 'login_expired');
      }
      if (!login && !finish && token === undefined) {
        if (logout) {
          setCookie(context, SESSION_COOKIE, '', 0);
          return context.json({ ok: true });
        }
        return context.json({ error: 'session_required' }, 401);
      }

      const contentType = request.headers.get('Content-Type') ?? undefined;
      let body: Uint8Array<ArrayBuffer> | undefined;
      let rewardId: string | undefined;
      if (method === 'POST') {
        const encoding = request.headers.get('Content-Encoding');
        if (encoding !== null && encoding.toLowerCase() !== 'identity') {
          return context.json({ error: 'unsupported_media_type' }, 415);
        }
        if (Number(request.headers.get('Content-Length')) > MAX_BODY_BYTES) {
          return context.json({ error: 'request_too_large' }, 413);
        }
        try {
          body = await readBoundedStreamBytes(request.body, MAX_BODY_BYTES);
        } catch {
          return context.json({ error: 'invalid_request' }, 400);
        }
        if (body === undefined) return context.json({ error: 'request_too_large' }, 413);
        if (body.byteLength !== 0 && !JSON_MEDIA_TYPE.test(contentType ?? '')) {
          return context.json({ error: 'unsupported_media_type' }, 415);
        }
        if (claim) {
          rewardId = claimRewardId(body);
          if (rewardId === undefined) return context.json({ error: 'invalid_request' }, 400);
        }
        if (redeem && !validRedemption(body)) return context.json({ error: 'invalid_request' }, 400);
      }

      try {
        const response = await gateway.forward(path + url.search, method, {
          ...(token === undefined ? {} : { token }),
          ...((login || finish) && binding !== undefined ? { binding } : {}),
        }, body, method === 'POST' ? contentType : undefined);

        if (response.status === 401) {
          const rejection = await readControlResponse(response, 401);
          if (finish) {
            return finishRedirect(context, rejection?.error === 'invalid_handoff' ? 'login_expired' : 'login_unavailable');
          }
          // Only a confirmed absent or revoked central session can settle logout.
          if (login || rejection?.error !== 'invalid_token') return unavailable(context);
          if (redeem) return context.json({ error: 'invalid_token' }, 401);
          if (logout) {
            setCookie(context, SESSION_COOKIE, '', 0);
            return context.json({ ok: true });
          }
          return context.json({ error: 'session_required' }, 401);
        }
        if (response.status === 403 && logout) {
          const rejection = await readControlResponse(response, 403);
          if (rejection?.error === 'owner_mismatch') {
            return context.json({ error: 'owner_mismatch' }, 403);
          }
          return unavailable(context);
        }

        if (rewards && token !== undefined) {
          if ((redeem && response.status === 400) || response.status === 403 || response.status === 409) {
            const rejection = await readControlResponse(response, response.status);
            const error = rejection?.error;
            if (response.status === 400 && error === 'invalid_request') {
              return context.json({ error }, 400);
            }
            if (response.status === 403 && (error === 'owner_mismatch' || error === 'operation_denied')) {
              return context.json({ error }, 403);
            }
            if (response.status === 409 && error === 'reward_unavailable') {
              return context.json({ error }, 409);
            }
            return unavailable(context);
          }
          const data = await readControlResponse(response, 200, method === 'GET' ? MAX_BODY_BYTES : MAX_CONTROL_RESPONSE_BYTES);
          if (!data) return unavailable(context);
          const result = method === 'GET' ? rewardList(data, token) : rewardReceipt(data, rewardId);
          return result === undefined ? unavailable(context) : context.json(result);
        }

        if (notes) {
          if (response.status === 204 || response.status === 205) return context.body(null, response.status);
          if ((response.status >= 300 && response.status < 400)
              || !JSON_MEDIA_TYPE.test(response.headers.get('Content-Type') ?? '')) {
            await response.body?.cancel();
            return unavailable(context);
          }
          // Preserve response bytes and HTTP status. All response headers are rebuilt here.
          const headers = new Headers({ 'Content-Type': 'application/json' });
          if (path === '/api/browser/notes/push' && response.status === 409) {
            const bytes = await readBoundedStreamBytes(response.body, MAX_PUSH_REFUSAL_BYTES);
            if (!bytes || !validPushConflict(bytes)) return unavailable(context);
            return context.newResponse(bytes, { status: 409, headers });
          }
          if (path === '/api/browser/notes/push' && response.status === 429) {
            const retryAfter = await uploadRetryAfter(response);
            if (retryAfter !== undefined) headers.set('Retry-After', retryAfter);
          }
          return context.newResponse(response.body, { status: response.status as StatusCode, headers });
        }

        const data = await readControlResponse(response);
        if (finish) {
          if (typeof data?.token !== 'string' || !OPAQUE.test(data.token)) return finishRedirect(context, 'login_unavailable');
          setCookie(context, SESSION_COOKIE, data.token, 12 * 60 * 60);
          setCookie(context, LOGIN_COOKIE, '', 0);
          return finishRedirect(context);
        }
        if (login && binding !== undefined && googleAuthUrl(data?.url)) {
          setCookie(context, LOGIN_COOKIE, binding, 10 * 60);
          return context.json({ url: data.url });
        }
        if (logout && data?.ok === true) {
          setCookie(context, SESSION_COOKIE, '', 0);
          return context.json({ ok: true });
        }
        if (path === '/api/browser/session' && typeof data?.ownerId === 'string' && UUID.test(data.ownerId)) {
          return context.json({ ownerId: data.ownerId });
        }
        return unavailable(context);
      } catch {
        return finish ? finishRedirect(context, 'login_unavailable') : unavailable(context);
      }
    });
  }
}
