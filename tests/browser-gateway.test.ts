import assert from 'node:assert/strict';
import { createHash, createHmac } from 'node:crypto';
import test from 'node:test';
import { createApp } from '../src/app.js';

const browser = 'https://web.example.invalid';
const central = 'https://central.example.invalid';
const key = '42'.repeat(32);
const token = Buffer.alloc(32, 1).toString('base64url');
const ticket = Buffer.alloc(32, 2).toString('base64url');
const owner = '12580d9a-e5a9-4dde-b74b-65b51f5fff1e';
const staleOwner = '1d7d1190-69e3-4241-a6bf-01eaaf5d3ce2';
const authUrl = 'https://accounts.google.com/o/oauth2/v2/auth?response_type=code&state=fixture';
const sessionCookie = '__Host-atomic_browser=' + token;
const ownerQuery = '?owner=' + owner;
const env = {
  ATOMIC_BROWSER_ENABLED: 'true',
  ATOMIC_BROWSER_ORIGIN: browser,
  ATOMIC_APP_SERVER_URL: central,
  ATOMIC_BROWSER_DELEGATION_KEY: key,
};

const responseHeaders = {
  'Set-Cookie': 'unexpected=1',
  'Cache-Control': 'public, max-age=86400',
  'Referrer-Policy': 'unsafe-url',
  'Access-Control-Allow-Origin': '*',
  'X-Atomic-Signature': 'upstream-private',
  'X-Internal': 'upstream-private',
};
const json = (value: unknown, status = 200) => Response.json(value, { status, headers: responseHeaders });

interface CentralCall {
  readonly target: string;
  readonly method: string;
  readonly headers: Headers;
  readonly body: Buffer;
  readonly origin: string;
  readonly redirect: RequestRedirect | undefined;
}

function setup(reply: (call: CentralCall) => Response, config = env, allowInsecureLoopback = false) {
  const calls: CentralCall[] = [];
  const transport: typeof fetch = async (input, init) => {
    const url = new URL(String(input));
    const call = {
      origin: url.origin,
      target: url.pathname + url.search,
      method: init?.method ?? '',
      body: Buffer.from(init?.body as Uint8Array ?? []),
      headers: new Headers(init?.headers),
      redirect: init?.redirect,
    };
    calls.push(call);
    return reply(call);
  };
  const app = createApp({ env: config, browserGateway: { fetch: transport, allowInsecureLoopback } });
  return { calls, send: (target: string, init?: RequestInit) => app.request(browser + target, init) };
}

function post(body?: RequestInit['body'], headers?: HeadersInit): RequestInit {
  const outgoing = new Headers({ Origin: browser, 'X-Atomic-Client': 'web', 'Content-Type': 'application/json' });
  new Headers(headers).forEach((value, name) => outgoing.set(name, value));
  return { method: 'POST', ...(body === undefined ? {} : { body }), headers: outgoing };
}

function signOkay(call: CentralCall): boolean {
  const { headers } = call;
  const millis = headers.get('X-Atomic-Timestamp') ?? '';
  const nonce = headers.get('X-Atomic-Nonce') ?? '';
  if (!/^\d{13}$/.test(millis) || Math.abs(Date.now() - Number(millis)) > 30_000
      || !/^[a-f0-9]{32}$/.test(nonce)) return false;
  const bytesHash = createHash('sha256').update(call.body).digest('hex');
  const authorization = headers.get('Authorization');
  const binding = headers.get('X-Atomic-Browser-Binding') ?? '';
  const expected = createHmac('sha256', Buffer.alloc(32, 0x42))
    .update([millis, nonce, call.method, call.target, bytesHash, authorization?.slice(7) ?? '', binding].join('\n'))
    .digest('hex');
  return headers.get('X-Atomic-Signature') === expected;
}

function browserHeaders(response: Response) {
  assert.match(response.headers.get('Cache-Control') ?? '', /^no-store/);
  assert.equal(response.headers.get('Referrer-Policy'), 'no-referrer');
  assert.equal(response.headers.get('Access-Control-Allow-Origin'), null);
  assert.equal(response.headers.get('X-Atomic-Signature'), null);
  assert.equal(response.headers.get('X-Internal'), null);
}

test('disabled and invalid configuration fail closed without reaching the central fixture', async () => {
  for (const [config, expected] of [
    [{ ...env, ATOMIC_BROWSER_ENABLED: 'TRUE' }, 404],
    [{ ...env, ATOMIC_BROWSER_ORIGIN: browser + '/' }, 503],
    [{ ...env, ATOMIC_APP_SERVER_URL: '' }, 503],
    [{ ...env, ATOMIC_APP_SERVER_URL: central + '/api' }, 503],
    [{ ...env, ATOMIC_APP_SERVER_URL: central + '/?' }, 503],
    [{ ...env, ATOMIC_APP_SERVER_URL: 'https://user@central.example.invalid' }, 503],
    [{ ...env, ATOMIC_APP_SERVER_URL: 'http://127.0.0.1:4081' }, 503],
    [{ ...env, ATOMIC_BROWSER_DELEGATION_KEY: 'xx'.repeat(32) }, 503],
  ] as const) {
    const { send, calls } = setup(() => json({ status: 'ok' }), config);
    assert.equal((await send('/api/ready')).status, 503);
    assert.equal((await send('/api/browser/session')).status, expected);
    assert.equal((await send('/api/browser/rewards' + ownerQuery, { headers: { Cookie: sessionCookie } })).status, expected);
    assert.equal((await send('/api/browser/rewards/claim' + ownerQuery, post(claimBody, { Cookie: sessionCookie }))).status, expected);
    assert.equal((await send(redeemPath + ownerQuery, post(redeemBody, { Cookie: sessionCookie }))).status, expected);
    assert.equal(calls.length, 0);
  }
  const { send, calls } = setup(() => json({ status: 'ok' }), { ...env, ATOMIC_APP_SERVER_URL: 'http://127.0.0.1:4081' }, true);
  assert.equal((await send('/api/ready')).status, 200);
  assert.equal(calls[0]?.origin, 'http://127.0.0.1:4081');
});

test('readiness probes central on each call with a signature and no browser credentials', async () => {
  let ready = false;
  const { send, calls } = setup(() => ready ? json({ status: 'ok', internal: 'fixture' }) : json({ status: 'not_ready' }, 503));
  const headers = { Cookie: sessionCookie, Authorization: 'Bearer client-supplied' };
  assert.equal((await send('/api/health')).status, 200);
  assert.equal((await send('/api/browser/ready', { headers })).status, 404);
  assert.equal(calls.length, 0);
  assert.equal((await send('/api/ready', { headers })).status, 503);
  ready = true;
  const response = await send('/api/ready', { headers });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { status: 'ok', service: 'atomic-notes-webapp-server' });
  assert.equal(calls.length, 2);
  for (const call of calls) {
    assert.equal(call.target, '/api/browser/ready');
    assert.equal(call.method, 'GET');
    assert.equal(call.headers.get('Authorization'), null);
    assert.equal(call.headers.get('X-Atomic-Browser-Binding'), null);
    assert.equal(call.headers.get('Cookie'), null);
    assert.ok(signOkay(call));
  }
  assert.notEqual(calls[0]?.headers.get('X-Atomic-Nonce'), calls[1]?.headers.get('X-Atomic-Nonce'));
});

test('only the allowlist and guarded methods are accepted', async () => {
  const { send, calls } = setup(() => json({}));
  for (const path of ['/api/browser/session/', '/api/browser/%73ession', '/api/browser/notes', '/api/notes/pull']) {
    assert.equal((await send(path)).status, 404);
  }
  for (const [path, allow] of [
    ['/api/browser/session', 'GET'], ['/api/browser/login', 'POST'], ['/api/browser/finish', 'GET'],
    ['/api/browser/logout', 'POST'], ['/api/browser/notes/pull', 'GET'], ['/api/browser/notes/push', 'POST'],
    ['/api/browser/rewards', 'GET'], [claimPath, 'POST'], [redeemPath, 'POST'],
  ] as const) {
    for (const method of ['HEAD', 'OPTIONS', allow === 'GET' ? 'POST' : 'GET']) {
      const response = await send(path, { method });
      assert.equal(response.status, 405);
      assert.equal(response.headers.get('Allow'), allow);
      browserHeaders(response);
    }
  }
  for (const path of ['/api/browser/login', '/api/browser/logout', '/api/browser/notes/push', claimPath, redeemPath]) {
    for (const headers of [
      { Origin: 'https://other.example.invalid' }, { Origin: 'null' }, { 'X-Atomic-Client': 'other' },
      { 'Sec-Fetch-Site': 'same-site' },
    ]) {
      assert.equal((await send(path + ownerQuery, post(undefined, headers as Record<string, string>))).status, 403);
    }
    assert.equal((await send(path + ownerQuery, { method: 'POST', headers: { 'X-Atomic-Client': 'web' } })).status, 403);
    assert.equal((await send(path + ownerQuery, { method: 'POST', headers: { Origin: browser } })).status, 403);
  }
  assert.equal((await send('/api/browser/session', { headers: { Origin: 'null' } })).status, 403);
  assert.equal((await send('/api/browser/finish?ticket=' + ticket, { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status, 403);
  assert.equal(calls.length, 0);
});

test('login, finish and session expose only their browser shapes', async () => {
  const { send, calls } = setup((call) => {
    if (call.target === '/api/browser/login') return json({ url: authUrl, token });
    if (call.target.startsWith('/api/browser/finish?')) return json({ token, code: 'private' });
    return json({ ownerId: owner, token, code: 'private' });
  });
  const spoof = { Authorization: 'Bearer browser-header', 'X-Atomic-Browser-Binding': 'browser-header', 'X-Atomic-Signature': 'browser-header' };
  const login = await send('/api/browser/login', post(undefined, { ...spoof, Cookie: sessionCookie }));
  browserHeaders(login);
  assert.deepEqual(await login.json(), { url: authUrl });
  const [loginCookie] = login.headers.getSetCookie();
  const binding = loginCookie?.split('=')[1]?.split(';')[0];
  assert.match(binding ?? '', /^[A-Za-z0-9_-]{43}$/);
  assert.deepEqual(login.headers.getSetCookie(), [
    '__Host-atomic_login=' + binding + '; Path=/; Max-Age=600; HttpOnly; Secure; SameSite=Lax',
  ]);
  assert.equal(calls[0]?.headers.get('X-Atomic-Browser-Binding'), binding);
  assert.equal(calls[0]?.headers.get('Authorization'), null);
  assert.equal(calls[0]?.headers.get('Origin'), null);
  assert.equal(calls[0]?.headers.get('X-Atomic-Client'), null);

  const finish = await send('/api/browser/finish?ticket=' + ticket, {
    headers: {
      ...spoof, Cookie: '__Host-atomic_login=' + binding + '; ' + sessionCookie,
      'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Mode': 'navigate', 'Sec-Fetch-Dest': 'document',
    },
  });
  assert.equal(finish.status, 303);
  assert.equal(finish.headers.get('Location'), '/');
  assert.equal(await finish.text(), '');
  browserHeaders(finish);
  assert.deepEqual(finish.headers.getSetCookie(), [
    sessionCookie + '; Path=/; Max-Age=43200; HttpOnly; Secure; SameSite=Lax',
    '__Host-atomic_login=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax',
  ]);
  assert.equal(calls[1]?.headers.get('X-Atomic-Browser-Binding'), binding);
  assert.equal(calls[1]?.headers.get('Authorization'), null);

  const session = await send('/api/browser/session', { headers: { ...spoof, Cookie: sessionCookie } });
  assert.deepEqual(await session.json(), { ownerId: owner });
  browserHeaders(session);
  assert.deepEqual(session.headers.getSetCookie(), []);
  assert.equal(calls[2]?.headers.get('X-Atomic-Browser-Binding'), null);
  assert.equal(calls[2]?.headers.get('Authorization'), 'Bearer ' + token);
  for (const call of calls) {
    assert.ok(signOkay(call));
    assert.equal(call.headers.get('Cookie'), null);
    assert.equal(call.redirect, 'error');
  }
});

test('invalid control responses and cookie or ticket ambiguity never expose upstream fields', async () => {
  let data: object = { url: 'https://accounts.google.com.other.invalid/o/oauth2/v2/auth?response_type=code' };
  const { send, calls } = setup(() => json(data));
  assert.equal((await send('/api/browser/login', post())).status, 503);
  data = { url: authUrl + '&code=private' };
  assert.equal((await send('/api/browser/login', post())).status, 503);

  const finishPath = '/api/browser/finish?ticket=' + ticket;
  const binding = '__Host-atomic_login=' + token;
  for (const [target, cookie] of [[finishPath, binding + '; ' + binding], [finishPath + '&ticket=' + ticket, binding]]) {
    const response = await send(target!, { headers: { Cookie: cookie! } });
    assert.equal(response.headers.get('Location'), '/?error=login_expired');
    assert.deepEqual(response.headers.getSetCookie(), []);
  }
  data = { token: token + ';unexpected' };
  const finish = await send(finishPath, { headers: { Cookie: binding } });
  assert.equal(finish.headers.get('Location'), '/?error=login_unavailable');
  assert.equal(await finish.text(), '');
  assert.deepEqual(finish.headers.getSetCookie(), []);
  const session = await send('/api/browser/session', { headers: { Cookie: sessionCookie + '; ' + sessionCookie } });
  assert.equal(session.status, 401);
  assert.equal(calls.length, 3);
});

const rewardsPath = '/api/browser/rewards';
const claimPath = rewardsPath + '/claim';
const redeemPath = rewardsPath + '/redeem';
const syntheticCode = '0123456789abcdef'.repeat(2);
const redeemBody = '{\n "code" : "' + syntheticCode + '"\t}\r\n';
const reward = {
  id: '0155e024-0f96-4567-9abe-2405850f46dd', kind: 'welcome', title: 'Welcome!',
  coins: 100, ends_at: '2027-01-01T00:00:00.000Z',
};
const claimBody = '{ "reward_id": "' + reward.id + '" }\n';
const receipt = {
  reward_id: reward.id, coins: reward.coins, receipt_id: '5c0bbb55-cac7-4acb-9d8c-596264552912',
  claimed_at: '2026-12-01T12:00:00Z',
};

test('browser sessions can receive reward receipts while admin and native economy routes stay private', async () => {
  const { send, calls } = setup(() => json({
    ...receipt, notice: 'pending', evidence: 'synthetic-operator-evidence',
  }));
  const headers = { Cookie: sessionCookie, Origin: browser, 'Sec-Fetch-Site': 'same-origin' };
  const retryNoticesBody = JSON.stringify({ action: 'retry_notices', reward_id: reward.id });
  const unsupportedRoutes = [
    ['POST', '/api/admin/insights'],
    ['GET', '/api/admin/coins'],
    ['POST', '/api/admin/rewards', retryNoticesBody],
    ['POST', '/api/browser/admin/rewards', retryNoticesBody],
    ['GET', '/api/energy'],
    ['GET', '/api/energy/coins'],
    ['GET', '/api/energy/rewards'],
    ['POST', '/api/energy/convert'],
    ['POST', '/api/energy/note-limit'],
    ['GET', '/api/browser/ledger'],
    ['GET', '/api/browser/receipts'],
    ['GET', '/api/notifications'],
    ['GET', '/api/browser/notifications'],
  ] as const;
  for (const [method, path, body] of unsupportedRoutes) {
    const response = await send(path, method === 'POST' ? post(body, headers) : { headers });
    assert.equal(response.status, 404, `${method} ${path}`);
    assert.deepEqual(await response.json(), { error: 'not_found' });
    assert.deepEqual(response.headers.getSetCookie(), []);
  }
  assert.equal(calls.length, 0);

  for (const [path, body] of [[claimPath, claimBody], [redeemPath, redeemBody]] as const) {
    const response = await send(path + ownerQuery, post(body, headers));
    assert.equal(response.status, 200, path);
    assert.deepEqual(await response.json(), receipt, path);
  }
  assert.deepEqual(calls.map(call => call.target), [claimPath + ownerQuery, redeemPath + ownerQuery]);
});

test('browser sessions cannot acknowledge a private inbox notification', async () => {
  const { send, calls } = setup(() => json({ ownerId: owner }));
  const headers = { Cookie: sessionCookie, 'Sec-Fetch-Site': 'same-origin' };
  const noticeId = 'c931eb28-744b-43fe-819b-a4488f8ecfc1';

  for (const prefix of ['/api', '/api/browser']) {
    const path = `${prefix}/notifications/${noticeId}/acknowledge`;
    const response = await send(path + ownerQuery, post('{}', headers));
    assert.equal(response.status, 404, path);
    assert.deepEqual(await response.json(), { error: 'not_found' });
    assert.deepEqual(response.headers.getSetCookie(), []);
  }
  assert.equal(calls.length, 0);

  const session = await send('/api/browser/session', { headers });
  assert.equal(session.status, 200);
  assert.deepEqual(await session.json(), { ownerId: owner });
  assert.deepEqual(calls.map(call => call.target), ['/api/browser/session']);
});

test('the browser gateway does not forward notification or campaign routes', async () => {
  const { send, calls } = setup(() => json({ ownerId: owner, token }));
  const headers = { Cookie: sessionCookie, Origin: browser, 'Sec-Fetch-Site': 'same-origin' };
  const noticeId = 'c931eb28-744b-43fe-819b-a4488f8ecfc1';
  const routes = [
    ['GET', '/notifications'],
    ['POST', `/notifications/${noticeId}/read?opened=1`],
    ['GET', '/admin/campaigns'],
    ['POST', '/admin/campaigns'],
    ['GET', '/admin/notifications'],
    ['POST', '/admin/notifications'],
    ['GET', '/public/notifications/active'],
  ] as const;

  for (const [method, route] of routes) {
    for (const prefix of ['/api', '/api/browser']) {
      const path = prefix + route;
      const response = await send(path, method === 'POST' ? post('{}', headers) : { headers });
      assert.equal(response.status, 404, `${method} ${path}`);
      assert.deepEqual(await response.json(), { error: 'not_found' }, `${method} ${path}`);
      assert.deepEqual(response.headers.getSetCookie(), [], `${method} ${path}`);
    }
  }
  assert.equal(calls.length, 0);

  const session = await send('/api/browser/session', { headers });
  assert.equal(session.status, 200);
  assert.deepEqual(await session.json(), { ownerId: owner });
  assert.deepEqual(session.headers.getSetCookie(), []);
  assert.deepEqual(calls.map(call => call.target), ['/api/browser/session']);
  assert.equal(calls[0]?.headers.get('Authorization'), 'Bearer ' + token);
});

test('rewards sign only the delegated session, owner query and exact claim bytes across retries', async () => {
  const rewards = ['welcome', 'retention', 'milestone', 'compensation', 'promotion']
    .map((kind, index) => ({ ...reward, kind, coins: index === 0 ? 100 : 1 }));
  const { send, calls } = setup(call => call.method === 'GET'
    ? json({ rewards: rewards.map(item => ({ ...item, token })), session: token })
    : json({ ...receipt, token, owner }));
  const headers = {
    Cookie: sessionCookie + '; __Host-atomic_login=' + ticket, Authorization: 'Bearer spoof',
    'X-Atomic-Browser-Binding': 'spoof', 'X-Atomic-Signature': 'spoof',
  };
  const list = await send(rewardsPath + ownerQuery, { headers });
  assert.equal(list.status, 200);
  assert.deepEqual(await list.json(), { rewards });
  browserHeaders(list);
  assert.deepEqual(list.headers.getSetCookie(), []);
  for (let retry = 0; retry < 2; retry++) {
    const claim = await send(claimPath + ownerQuery, post(claimBody, headers));
    assert.equal(claim.status, 200);
    assert.deepEqual(await claim.json(), receipt);
    browserHeaders(claim);
    assert.deepEqual(claim.headers.getSetCookie(), []);
  }
  assert.deepEqual(calls.map(call => [call.method, call.target, call.body.toString()]), [
    ['GET', '/api/browser/rewards' + ownerQuery, ''],
    ['POST', '/api/browser/rewards/claim' + ownerQuery, claimBody],
    ['POST', '/api/browser/rewards/claim' + ownerQuery, claimBody],
  ]);
  assert.equal(new Set(calls.map(call => call.headers.get('X-Atomic-Nonce'))).size, 3);
  for (const call of calls) {
    assert.ok(signOkay(call));
    assert.equal(call.origin, central);
    assert.equal(call.redirect, 'error');
    assert.equal(call.headers.get('Cookie'), null);
    assert.equal(call.headers.get('X-Atomic-Browser-Binding'), null);
    assert.equal(call.headers.get('Authorization'), 'Bearer ' + token);
    assert.equal(call.headers.get('Content-Type'), call.method === 'GET' ? null : 'application/json');
  }
});

test('rewards require exactly one owner, same-origin access and one session cookie before delegation', async () => {
  const { send, calls } = setup(() => json({}));
  for (const path of [rewardsPath, claimPath, redeemPath]) {
    const request = (query: string, headers: Record<string, string>) =>
      send(path + query, path === rewardsPath ? { headers } : post(path === redeemPath ? redeemBody : claimBody, headers));
    const headers = { Cookie: sessionCookie };
    for (const query of ['', '?owner=bad', ownerQuery + '&owner=' + owner, ownerQuery + '&coins=5',
      ownerQuery + '&reward_id=' + reward.id, ownerQuery + '&code=invalid', ownerQuery + '&extra']) {
      const response = await request(query, headers);
      assert.equal(response.status, 400);
      assert.deepEqual(await response.json(), { error: 'invalid_owner' });
    }
    assert.equal((await request(ownerQuery, { Authorization: 'Bearer ' + token })).status, 401);
    assert.equal((await request(ownerQuery, { Cookie: sessionCookie + '; ' + sessionCookie })).status, 401);
    assert.equal((await request(ownerQuery, { ...headers, Origin: central })).status, 403);
    assert.equal((await request(ownerQuery, { ...headers, 'Sec-Fetch-Site': 'cross-site' })).status, 403);
  }
  assert.equal(calls.length, 0);
});

test('claims reject extra fields, duplicate keys, malformed JSON and non-v4 IDs without signing', async () => {
  const { send, calls } = setup(() => json(receipt));
  const headers = { Cookie: sessionCookie };
  for (const body of [
    '', '{', '{}', 'null', '[]', '{"reward_id":42}', '{"reward_id":["' + reward.id + '"]}',
    '{"reward_id":"' + owner + '","reward_id":"' + reward.id + '"}',
    JSON.stringify({ reward_id: reward.id, owner }), JSON.stringify({ reward_id: reward.id, coins: 10 }),
    JSON.stringify({ reward_id: reward.id, amount: 1 }), JSON.stringify({ reward_id: 'bad' }),
    claimBody.replace('-4567-', '-1567-'), claimBody.replace('-9abe-', '-cabe-'),
  ]) {
    assert.equal((await send(claimPath + ownerQuery, post(body, headers))).status, 400, body);
  }
  for (const extra of [{ 'Content-Type': 'text/plain' }, { 'Content-Encoding': 'gzip' }]) {
    assert.equal((await send(claimPath + ownerQuery, post(claimBody, { ...headers, ...extra }))).status, 415);
  }
  const invalidUtf8 = Buffer.concat([Buffer.from(claimBody), Buffer.of(0xff)]);
  assert.equal((await send(claimPath + ownerQuery, post(invalidUtf8, headers))).status, 400);
  assert.equal(calls.length, 0);
});

test('redemption signs the exact body on each attempt and exposes only the central receipt', async () => {
  const { send, calls } = setup(() => json({ ...receipt, code: syntheticCode, token, owner }));
  for (let attempt = 0; attempt < 2; attempt++) {
    const response = await send(redeemPath + ownerQuery, post(redeemBody, {
      Cookie: sessionCookie, Authorization: 'Bearer spoof', 'X-Atomic-Browser-Binding': 'spoof',
    }));
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), receipt);
    assert.deepEqual(response.headers.getSetCookie(), []);
    browserHeaders(response);
  }
  assert.equal(calls.length, 2);
  assert.notEqual(calls[0]?.headers.get('X-Atomic-Nonce'), calls[1]?.headers.get('X-Atomic-Nonce'));
  for (const call of calls) {
    assert.equal(call.origin, central);
    assert.equal(call.target, '/api/browser/rewards/redeem' + ownerQuery);
    assert.equal(call.method, 'POST');
    assert.equal(call.redirect, 'error');
    assert.equal(call.headers.get('Cookie'), null);
    assert.equal(call.headers.get('X-Atomic-Browser-Binding'), null);
    assert.equal(call.headers.get('Authorization'), 'Bearer ' + token);
    assert.equal(call.headers.get('Content-Type'), 'application/json');
    assert.ok(call.body.equals(Buffer.from(redeemBody)));
    assert.ok(signOkay(call));
  }
});

test('redemption requires one canonical code without normalization or claim fallback', async () => {
  const { send, calls } = setup(() => json(receipt));
  const headers = { Cookie: sessionCookie };
  for (const body of [
    '', '{}', 'null', '[{}]', '{', claimBody, '\ufeff' + redeemBody, redeemBody + '{}',
    redeemBody.replace('code', 'co\\u0064e'), redeemBody.replace('0', '\\u0030'),
    redeemBody.replace('}', ', "code":"' + syntheticCode + '"}'),
    JSON.stringify({ code: syntheticCode, reward_id: reward.id }),
    JSON.stringify({ code: syntheticCode, owner }),
    ...[null, 42, [syntheticCode], {}, syntheticCode.toUpperCase(), syntheticCode.slice(1),
      syntheticCode + '0', ' ' + syntheticCode, syntheticCode.replace('0', '０'),
      syntheticCode.replace('0', 'g'), syntheticCode.replace('0', '-'),
    ].map(code => JSON.stringify({ code })),
    Buffer.concat([Buffer.from(redeemBody), Buffer.of(0xff)]),
  ]) {
    const response = await send(redeemPath + ownerQuery, post(body, headers));
    assert.equal(response.status, 400);
    assert.deepEqual(await response.json(), { error: 'invalid_request' });
  }
  for (const extra of [{ 'Content-Type': 'text/plain' }, { 'Content-Encoding': 'gzip' }]) {
    assert.equal((await send(redeemPath + ownerQuery, post(redeemBody, { ...headers, ...extra }))).status, 415);
  }
  assert.equal((await send(claimPath + ownerQuery, post(redeemBody, headers))).status, 400);
  assert.equal(calls.length, 0);
});

test('redemption rejects malformed receipts and never forwards upstream diagnostics', async () => {
  for (const reply of [
    ...[{ reward_id: undefined }, { reward_id: reward.id.replace('-4567-', '-1567-') },
      { receipt_id: syntheticCode }, { coins: 0 }, { coins: 101 }, { coins: 1.5 }, { coins: '1' },
      { claimed_at: '2027-02-29T12:00:00Z' }, { claimed_at: '2027-01-01T12:00:00+01:00' },
      { claimed_at: '2027-01-01T12:00:00.' + '1'.repeat(32) + 'Z' },
      { detail: 'x'.repeat(8192) },
    ].map(patch => () => json({ ...receipt, ...patch })),
    () => json({ rewards: [] }), () => json(receipt, 201), () => new Response(JSON.stringify(receipt)),
    () => new Response('{', { headers: { 'Content-Type': 'application/json' } }),
    () => { throw new Error(syntheticCode); },
  ]) {
    const { send, calls } = setup(reply);
    const response = await send(redeemPath + ownerQuery, post(redeemBody, { Cookie: sessionCookie }));
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
    assert.equal(calls.length, 1);
  }
});

test('redemption returns only confirmed errors without retrying as an ordinary claim', async () => {
  for (const [status, error, expected, code] of [
    [400, 'invalid_request', 400, 'invalid_request'], [400, syntheticCode, 503, 'browser_unavailable'],
    [401, 'invalid_token', 401, 'invalid_token'], [401, 'invalid_delegation', 503, 'browser_unavailable'],
    [403, 'owner_mismatch', 403, 'owner_mismatch'], [403, 'operation_denied', 403, 'operation_denied'],
    [409, 'reward_unavailable', 409, 'reward_unavailable'], [409, 'expired', 503, 'browser_unavailable'],
  ] as const) {
    const { send, calls } = setup(() => json({ error, token, detail: syntheticCode }, status));
    const response = await send(redeemPath + ownerQuery, post(redeemBody, { Cookie: sessionCookie }));
    assert.equal(response.status, expected);
    assert.deepEqual(await response.json(), { error: code });
    assert.deepEqual(response.headers.getSetCookie(), []);
    browserHeaders(response);
    assert.deepEqual(calls.map(call => call.target), [redeemPath + ownerQuery]);
  }
});

test('reward errors use only confirmed central codes and preserve the browser cookie', async () => {
  for (const [status, error, expected, code] of [
    [401, 'invalid_token', 401, 'session_required'], [401, 'invalid_delegation', 503, 'browser_unavailable'],
    [403, 'owner_mismatch', 403, 'owner_mismatch'], [403, 'operation_denied', 403, 'operation_denied'],
    [409, 'reward_unavailable', 409, 'reward_unavailable'], [409, token, 503, 'browser_unavailable'],
  ] as const) {
    const { send, calls } = setup(() => json({ error, token, detail: token }, status));
    const headers = { Cookie: sessionCookie };
    const query = '?owner=' + staleOwner;
    for (const response of [
      await send(rewardsPath + query, { headers }), await send(claimPath + query, post(claimBody, headers)),
    ]) {
      assert.equal(response.status, expected);
      assert.deepEqual(await response.json(), { error: code });
      assert.deepEqual(response.headers.getSetCookie(), []);
      browserHeaders(response);
    }
    assert.ok(calls.every(call => call.target.endsWith(query) && signOkay(call)));
  }
});

test('empty lists and valid UTC timestamps survive, malformed or redirected responses fail closed', async () => {
  const headers = { Cookie: sessionCookie };
  const entry = { ...reward, title: '🎉'.repeat(80), ends_at: '2027-01-01T00:00:00+00:00' };
  for (const rewards of [[], [entry], Array(50).fill(entry)]) {
    const { send } = setup(() => json({ rewards }));
    const response = await send(rewardsPath + ownerQuery, { headers });
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), { rewards });
  }
  for (const reply of [
    () => json({ token }), () => new Response(token),
    () => new Response('{', { headers: { 'Content-Type': 'application/json' } }),
    () => new Response(null, { status: 302, headers: { Location: central + '/' + token } }),
  ]) {
    const { send } = setup(reply);
    const response = await send(rewardsPath + ownerQuery, { headers });
    assert.equal(response.status, 503);
    assert.equal(response.headers.get('Location'), null);
    assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
  }
});

test('invalid reward data and mismatched receipts never reach the browser', async () => {
  const headers = { Cookie: sessionCookie };
  for (const patch of [{ id: 'bad' }, { kind: 'unknown' }, { title: '' }, { title: 'x'.repeat(81) },
    { title: 'session ' + token }, { coins: 0 }, { coins: 101 }, { coins: 5.5 }, { ends_at: 'tomorrow' },
    { ends_at: '2027-02-29T00:00:00Z' }, { ends_at: '2027-01-01T00:00:00+01:00' }]) {
    const { send } = setup(() => json({ rewards: [reward, { ...reward, ...patch }] }));
    const response = await send(rewardsPath + ownerQuery, { headers });
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
  }
  for (const patch of [{ reward_id: owner }, { receipt_id: token }, { coins: '1' }, { claimed_at: '2026-01-01' }]) {
    const { send } = setup(() => json({ ...receipt, ...patch }));
    const response = await send(claimPath + ownerQuery, post(claimBody, headers));
    assert.equal(response.status, 503);
    assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
  }
});

test('notes keep the query, standard push bytes, response status and JSON wire bytes', async () => {
  const payload = '{ "rows": [], "requestId": "' + owner + '", "mode": "standard" }\n';
  const pullPath = '/api/browser/notes/pull?after=10&since=2026-12-15T00%3a00%3a00Z&owner=' + owner + '&encOnly=true';
  const pushPath = '/api/browser/notes/push' + ownerQuery;
  const pullReply = '{ "rows": [], "nextSeq": 10 }\n';
  const pushReply = '{ "error": "note_sync_failed", "results": ['
    + '{"id":"' + owner + '","ok":false,"error":"note_write_interrupted"},'
    + '{"id":"' + staleOwner + '","ok":false,"error":"note_protected"}'
    + '], "charged": 0, "refunded": 0 }\n';
  const { send, calls } = setup((call) => new Response(call.method === 'GET' ? pullReply : pushReply, {
    status: call.method === 'GET' ? 200 : 502,
    headers: { ...responseHeaders, 'Content-Type': 'application/json', Location: 'https://redirect.invalid/', 'Content-Length': '99999' },
  }));
  const headers = { Cookie: sessionCookie, 'X-Atomic-Timestamp': '0', 'X-Atomic-Nonce': 'not-a-nonce', 'X-Other': 'client-metadata' };
  const pull = await send(pullPath, { headers });
  const push = await send(pushPath, post(payload, headers));
  for (const [response, status, bytes] of [[pull, 200, pullReply], [push, 502, pushReply]] as const) {
    assert.equal(response.status, status);
    assert.equal(await response.text(), bytes);
    assert.equal(response.headers.get('Location'), null);
    assert.equal(response.headers.get('Content-Length'), null);
    assert.deepEqual(response.headers.getSetCookie(), []);
    browserHeaders(response);
  }
  assert.deepEqual(calls.map((call) => call.target), [pullPath, pushPath]);
  assert.deepEqual(calls.map((call) => call.body.toString()), ['', payload]);
  assert.deepEqual(calls.map((call) => call.method), ['GET', 'POST']);
  for (const call of calls) {
    assert.ok(signOkay(call));
    assert.equal(call.origin, central);
    assert.equal(call.headers.get('X-Other'), null);
    assert.equal(call.headers.get('Origin'), null);
    assert.equal(call.headers.get('Cookie'), null);
    assert.equal(call.headers.get('X-Atomic-Client'), null);
  }
});

test('push preserves energy, cooldown and quota refusals without changing which ones release the envelope', async () => {
  for (const [status, reply] of [
    [409, '{ "error": "note_limit_reached", "limit": 50, "noRowsCommitted": true, "availableSlots": 2 }\n'],
    [409, '{ "error": "insufficient_energy" }\n'],
    [409, '{ "error": "sync_request_mismatch" }\n'],
    [429, '{ "error": "sync_cooldown", "retry_after_seconds": 3599 }\n'],
    [429, '{ "error": "quota_refusal_rate_limited", "retry_after_seconds": 45 }\n'],
  ] as const) {
    const { send, calls } = setup(() => new Response(reply, {
      status,
      headers: { ...responseHeaders, 'Content-Type': 'application/json; charset=UTF-8' },
    }));
    const response = await send('/api/browser/notes/push' + ownerQuery, post(
      '{ "rows": [], "requestId": "' + owner + '", "mode": "standard" }',
      { Cookie: sessionCookie },
    ));
    assert.equal(response.status, status);
    assert.equal(await response.text(), reply);
    assert.equal(response.headers.get('Retry-After'), null);
    browserHeaders(response);
    assert.deepEqual(response.headers.getSetCookie(), []);
    assert.equal(calls.length, 1);
    assert.ok(signOkay(calls[0]!));
  }
});

test('ambiguous push quota replies cannot authorize replacing a pending request', async () => {
  const receipt = '{"error":"note_limit_reached","limit":50,"noRowsCommitted":true,"availableSlots":2}';
  for (const reply of [
    '{"error":"note_limit_reached","limit":50}',
    '{"error":"note_limit_reached","noRowsCommitted":true}',
    receipt.replace('true', 'false'),
    receipt.replace('true', '"true"'),
    receipt.replace('50', '0').replace(':2', ':0'),
    receipt.replace('50', '9007199254740992'),
    receipt.replace('50', '50.0'),
    ...['-1', '51', '2e0', '2.5', '"2"', 'null'].map(value => receipt.replace(':2', ':' + value)),
    receipt.replace('true', 'false,"noRowsCommitted":true'),
    receipt.replace('50', '1,"l\\u0069mit":50'),
    receipt.replace('{', '{"error":"insufficient_energy",'),
    receipt.replace('}', ',"error":"insufficient_energy"}'),
    receipt.replace('}', ',"charged":1}'),
    receipt.slice(0, -1),
    Buffer.concat([Buffer.from(receipt), Buffer.of(0xff)]),
  ]) {
    const { send, calls } = setup(() => new Response(reply, {
      status: 409, headers: { ...responseHeaders, 'Content-Type': 'application/json', 'Retry-After': '1' },
    }));
    const response = await send('/api/browser/notes/push' + ownerQuery, post('{}', { Cookie: sessionCookie }));
    assert.equal(response.status, 503, String(reply));
    assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
    assert.equal(response.headers.get('Retry-After'), null);
    assert.deepEqual(response.headers.getSetCookie(), []);
    browserHeaders(response);
    assert.equal(calls.length, 1);
  }
});

test('chunked push conflicts preserve exact receipt bytes up to the cap and cancel on overflow', async () => {
  const receipt = Buffer.from('{\n "availableSlots": 0, "noRowsCommitted": true, "limit": 1500, "error": "note_limit_reached" }\n');
  const padded = Buffer.concat([receipt, Buffer.alloc(512 - receipt.length, 32)]);
  for (const overflow of [false, true]) {
    let cancelled = false;
    const { send } = setup(() => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(padded.subarray(0, 19));
        controller.enqueue(padded.subarray(19));
        if (overflow) controller.enqueue(Buffer.of(32));
        else controller.close();
      },
      cancel() { cancelled = true; },
    }), { status: 409, headers: { 'Content-Type': 'application/json', 'Content-Length': '1' } }));
    const response = await send('/api/browser/notes/push' + ownerQuery, post('{}', { Cookie: sessionCookie }));
    assert.equal(response.status, overflow ? 503 : 409);
    assert.equal(cancelled, overflow);
    assert.equal(response.headers.get('Content-Length'), null);
    if (overflow) assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
    else assert.deepEqual(Buffer.from(await response.arrayBuffer()), padded);
  }
});

test('push conflict inspection leaves pull conflicts and per-row failures untouched', async () => {
  const pull = '{"error":"note_content_mismatch","noteId":"' + owner + '","version":4}';
  const push = '{"error":"note_sync_failed","results":[{"id":"' + owner
    + '","ok":false,"error":"note_limit_reached"}],"charged":0,"refunded":0}';
  for (const [route, status, body] of [['pull', 409, pull], ['push', 502, push]] as const) {
    const reply = body.padEnd(513);
    const { send } = setup(() => new Response(reply, { status, headers: { 'Content-Type': 'application/json' } }));
    const headers = { Cookie: sessionCookie };
    const response = await send('/api/browser/notes/' + route + ownerQuery,
      route === 'pull' ? { headers } : post('{}', headers));
    assert.equal(response.status, status);
    assert.equal(await response.text(), reply);
  }
});

test('push passes only matching Server retry seconds within each refusal window', async () => {
  for (const [error, seconds] of [
    ['sync_cooldown', 1], ['sync_cooldown', 604800], ['quota_refusal_rate_limited', 900],
  ] as const) {
    const reply = '{ "error": "' + error + '", "retry_after_seconds": ' + seconds + ' }\n';
    const { send, calls } = setup(() => new Response(reply, {
      status: 429,
      headers: {
        ...responseHeaders, 'Content-Type': 'application/json; charset=UTF-8',
        'Retry-After': String(seconds), 'X-RateLimit-Reset': 'private', Location: 'https://redirect.invalid/',
      },
    }));
    const response = await send('/api/browser/notes/push' + ownerQuery,
      post('{}', { Cookie: sessionCookie, 'Retry-After': '33' }));
    assert.equal(calls[0]?.headers.get('Retry-After'), null);
    assert.equal(response.status, 429);
    assert.equal(response.headers.get('Retry-After'), String(seconds));
    assert.equal(response.headers.get('X-RateLimit-Reset'), null);
    assert.equal(response.headers.get('Location'), null);
    assert.deepEqual(response.headers.getSetCookie(), []);
    browserHeaders(response);
    assert.equal(await response.text(), reply);
  }
});

test('retry inspection preserves chunked bytes across the size boundary', async () => {
  const refusal = Buffer.from('{"retry_after_seconds":45,"error":"sync_cooldown"}');
  const padded = Buffer.concat([refusal, Buffer.alloc(512 - refusal.length, 32)]);
  for (const tail of [Buffer.alloc(0), Buffer.of(32), Buffer.of(0xff)]) {
    const { send } = setup(() => new Response(new ReadableStream({
      start(controller) {
        controller.enqueue(padded.subarray(0, 12));
        controller.enqueue(padded.subarray(12));
        controller.enqueue(tail);
        controller.close();
      },
    }), { status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': '45' } }));
    const response = await send('/api/browser/notes/push' + ownerQuery, post('{}', { Cookie: sessionCookie }));
    assert.equal(response.status, 429);
    assert.equal(response.headers.get('Retry-After'), tail.length ? null : '45');
    assert.deepEqual(Buffer.from(await response.arrayBuffer()), Buffer.concat([padded, tail]));
  }
});

test('invalid or unrelated retry hints never change the notes response bytes or status', async () => {
  const cooldown = '{"error":"sync_cooldown","retry_after_seconds":45}';
  for (const [hint, reply, status = 429, pull = false] of [
    ...['0', '045', '-45', '+45', '45.0', '45s', '45, 45', '4.5e1', 'Wed, 21 Oct 2015 07:28:00 GMT']
      .map(hint => [hint, cooldown] as const),
    ['604801', '{"error":"sync_cooldown","retry_after_seconds":604801}'],
    ['901', '{"error":"quota_refusal_rate_limited","retry_after_seconds":901}'],
    ['44', cooldown],
    ['0', '{"error":"sync_cooldown","retry_after_seconds":0}'],
    ['45', '{"error":"sync_cooldown","retry_after_seconds":45.0}'],
    ['45', '{"error":"sync_cooldown","retry_after_seconds":"45"}'],
    ['45', '{"error":"sync_cooldown","retry_after_seconds":1,"retry_after_seconds":45}'],
    ['45', '{"error":"other","retry_after_seconds":45}'],
    ['45', 'invalid JSON'],
    ['45', cooldown + ' '.repeat(9000)],
    ['45', cooldown, 200], ['45', cooldown, 409], ['45', cooldown, 503], ['45', cooldown, 429, true],
  ] as const) {
    const { send } = setup(() => new Response(reply, {
      status, headers: { 'Content-Type': 'application/json', 'Retry-After': hint },
    }));
    const headers = { Cookie: sessionCookie };
    const response = pull
      ? await send('/api/browser/notes/pull' + ownerQuery, { headers })
      : await send('/api/browser/notes/push' + ownerQuery, post('{}', headers));
    assert.equal(response.headers.get('Retry-After'), null, hint);
    assert.equal(response.status, status);
    assert.equal(await response.text(), reply);
  }
});

test('push signs the original bytes when a stream reuses its read buffer between pulls', async () => {
  const { send, calls } = setup(() => json({ ok: true, results: [] }));
  const payload = Buffer.from(JSON.stringify({ rows: [], requestId: owner, mode: 'standard' }));
  const buffer = new Uint8Array(7);
  let offset = 0;
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (offset === payload.length) return controller.close();
      const length = payload.copy(buffer, 0, offset);
      controller.enqueue(buffer.subarray(0, length));
      offset += length;
    },
  }, { highWaterMark: 0 });
  const response = await send('/api/browser/notes/push' + ownerQuery, {
    ...post(stream, { Cookie: sessionCookie }), duplex: 'half',
  } as RequestInit);
  assert.equal(response.status, 200);
  assert.equal(calls.length, 1);
  assert.deepEqual(calls[0]!.body, payload);
  assert.ok(signOkay(calls[0]!));
});

test('oversize declared or streamed POSTs, encoded bodies and invalid owners never get signed', async () => {
  const { send, calls } = setup(() => json({}));
  const headers = { Cookie: sessionCookie };
  const push = '/api/browser/notes/push';
  for (const query of ['', '?owner=invalid', ownerQuery + '&owner=' + staleOwner]) {
    assert.equal((await send(push + query, post('{}', headers))).status, 400);
    assert.equal((await send('/api/browser/notes/pull' + query, { headers })).status, 400);
    assert.equal((await send('/api/browser/logout' + query, post(undefined, headers))).status, 400);
  }
  const limit = 4 * 1024 * 1024;
  assert.equal((await send(push + ownerQuery, post('{}', { ...headers, 'Content-Length': String(limit + 1) }))).status, 413);
  assert.equal((await send(push + ownerQuery, post('{}', { ...headers, 'Content-Encoding': 'gzip' }))).status, 415);
  let cancelled = false;
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      controller.enqueue(new Uint8Array(limit));
      controller.enqueue(Uint8Array.of(1));
    },
    cancel() { cancelled = true; },
  });
  const chunked = { ...post(stream, { ...headers, 'Content-Length': '2' }), duplex: 'half' } as RequestInit;
  assert.equal((await send(push + ownerQuery, chunked)).status, 413);
  assert.equal(cancelled, true);
  assert.equal(calls.length, 0);
  const exactLimit = new Uint8Array(limit).fill(0x20);
  exactLimit.set(Buffer.from('{}'));
  assert.equal((await send(push + ownerQuery, post(exactLimit, headers))).status, 200);
  assert.equal(calls[0]?.body.length, limit);
  assert.ok(signOkay(calls[0]!));
});

test('central owner fence and confirmed revocation control when the browser cookie clears', async () => {
  let revoked = false;
  let outage = false;
  const nonceSet = new Set<string | null>();
  const { send, calls } = setup((call) => {
    const nonce = call.headers.get('X-Atomic-Nonce');
    if (!signOkay(call) || nonceSet.has(nonce)) return json({ error: 'delegation_rejected' }, 403);
    nonceSet.add(nonce);
    if (call.headers.get('Authorization') !== 'Bearer ' + token || revoked) return json({ error: 'invalid_token', detail: 'private' }, 401);
    if (call.target === '/api/browser/session') return json({ ownerId: owner });
    if (new URL(call.target, central).searchParams.get('owner') !== owner) return json({ error: 'owner_mismatch' }, 403);
    if (call.target.startsWith('/api/browser/notes/')) return json({ rows: [] });
    if (outage) throw new Error('fixture private transport error');
    revoked = true;
    return json({ ok: true, token });
  });
  const headers = { Cookie: sessionCookie };
  for (const path of ['/api/browser/logout', '/api/browser/notes/push', '/api/browser/notes/pull']) {
    const url = path + '?owner=' + staleOwner;
    const response = await send(url, path.endsWith('/pull') ? { headers } : post(undefined, headers));
    assert.equal(response.status, 403);
    assert.deepEqual(await response.json(), { error: 'owner_mismatch' });
    assert.deepEqual(response.headers.getSetCookie(), []);
  }
  assert.equal(revoked, false);
  outage = true;
  const logout = '/api/browser/logout' + ownerQuery;
  const failed = await send(logout, post(undefined, headers));
  assert.equal(failed.status, 503);
  assert.deepEqual(await failed.json(), { error: 'browser_unavailable' });
  assert.deepEqual(failed.headers.getSetCookie(), []);
  outage = false;
  for (let retry = 0; retry < 2; retry++) {
    const loggedOut = await send(logout, post(undefined, headers));
    assert.equal(loggedOut.status, 200);
    assert.deepEqual(await loggedOut.json(), { ok: true });
    assert.deepEqual(loggedOut.headers.getSetCookie(), [
      '__Host-atomic_browser=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax',
    ]);
  }
  const session = await send('/api/browser/session', { headers });
  assert.equal(session.status, 401);
  assert.deepEqual(await session.json(), { error: 'session_required' });
  assert.equal(calls.length, nonceSet.size);
});

test('central delegation rejection leaves cookies and session state intact', async () => {
  const headers = { Cookie: sessionCookie };
  const finishHeaders = { Cookie: '__Host-atomic_login=' + token };
  const finish = '/api/browser/finish?ticket=' + ticket;
  for (const unauthorized of [
    () => json({ error: 'invalid_delegation' }, 401),
    () => new Response('platform authentication', { status: 401 }),
  ]) {
    const { send } = setup(unauthorized);
    for (const response of [
      await send('/api/browser/session', { headers }),
      await send('/api/browser/notes/pull' + ownerQuery, { headers }),
      await send('/api/browser/notes/push' + ownerQuery, post('{}', headers)),
      await send('/api/browser/logout' + ownerQuery, post('{}', headers)),
      await send('/api/browser/login', post('{}')),
    ]) {
      assert.equal(response.status, 503);
      assert.deepEqual(await response.json(), { error: 'browser_unavailable' });
      assert.deepEqual(response.headers.getSetCookie(), []);
    }
    const response = await send(finish, { headers: finishHeaders });
    assert.equal(response.headers.get('Location'), '/?error=login_unavailable');
    assert.deepEqual(response.headers.getSetCookie(), []);
  }

  const expired = setup((call) => json({
    error: call.target.startsWith('/api/browser/finish') ? 'invalid_handoff' : 'invalid_token',
  }, 401));
  const finishResponse = await expired.send(finish, { headers: finishHeaders });
  assert.equal(finishResponse.headers.get('Location'), '/?error=login_expired');
  assert.deepEqual(finishResponse.headers.getSetCookie(), []);
  const pull = await expired.send('/api/browser/notes/pull' + ownerQuery, { headers });
  assert.equal(pull.status, 401);
  assert.deepEqual(await pull.json(), { error: 'session_required' });
});

test('outages and redirects fail closed without forwarding Location or rotating cookies', async () => {
  for (const reply of [
    () => { throw new Error('fixture private transport error'); },
    () => new Response(null, { status: 302, headers: { Location: 'https://redirect.invalid/?token=' + token } }),
  ]) {
    const { send } = setup(reply);
    assert.equal((await send('/api/ready')).status, 503);
    const browserResponse = await send('/api/browser/notes/pull' + ownerQuery, { headers: { Cookie: sessionCookie } });
    assert.equal(browserResponse.status, 503);
    assert.equal(browserResponse.headers.get('Location'), null);
    browserHeaders(browserResponse);
    const finish = await send('/api/browser/finish?ticket=' + ticket, { headers: { Cookie: '__Host-atomic_login=' + token } });
    assert.equal(finish.headers.get('Location'), '/?error=login_unavailable');
    assert.deepEqual(finish.headers.getSetCookie(), []);
  }
});
