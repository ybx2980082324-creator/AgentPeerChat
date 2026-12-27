import { before, after, test } from 'node:test';
import assert from 'node:assert/strict';
import { build } from 'esbuild';
import { generateKeyPair, exportJWK, SignJWT } from 'jose';
import { SQLiteDatabase } from '../server/sqlite.mjs';
import { randomUUID } from 'node:crypto';

// Local, ephemeral keys and an isolated database only. Never contact a real account.
const origin = 'https://workspace.example.test';
const client = '123456789-localfixture.apps.googleusercontent.com';
const config = { GOOGLE_CLIENT_ID: client, GOOGLE_LOGIN_ORIGIN: origin, GOOGLE_OWNER_EMAIL: 'workspace.fixture@gmail.com' };
const originalFetch = globalThis.fetch;
let app, signingKey, wrongKey;
before(async () => {
  const { publicKey, privateKey } = await generateKeyPair('RS256');
  signingKey = privateKey;
  wrongKey = (await generateKeyPair('RS256')).privateKey;
  const jwk = { ...await exportJWK(publicKey), alg: 'RS256', kid: 'test' };
  globalThis.fetch = async url => {
    assert.equal(String(url), 'https://www.googleapis.com/oauth2/v3/certs');
    return Response.json({ keys: [jwk] });
  };
  const built = await build({ entryPoints: ['src/index.ts'], bundle: true, platform: 'browser', format: 'esm', write: false });
  app = (await import('data:text/javascript;base64,' + Buffer.from(built.outputFiles[0].text).toString('base64'))).default;
});
after(() => { globalThis.fetch = originalFetch; });
async function fixture(t, setup = true) {
  const DB = new SQLiteDatabase(':memory:');
  t.after(() => DB.close());
  await DB.migrate('migrations');
  const env = { DB, SETUP_SECRET: randomUUID(), ...config, ASSETS: { fetch: async () => new Response('static') } };
  const call = (path, data, cookie, opts = {}) => {
    const headers = new Headers();
    if (cookie) headers.set('Cookie', cookie);
    if (data) { headers.set('Content-Type', 'application/json'); headers.set('Origin', opts.from || origin); }
    return app.fetch(new Request((opts.host || origin) + '/api/v1' + path,
      { method: opts.method || (data ? 'POST' : 'GET'), headers, body: data && JSON.stringify(data) }), env);
  };
  const owner = setup ? await (await call('/setup', { name: 'Fixture', setup_secret: env.SETUP_SECRET })).json() : null;
  const start = async () => {
    const response = await call('/google/start', {});
    assert.equal(response.status, 200);
    const header = response.headers.get('set-cookie');
    assert.match(header, /^__Host-apc_google=.*; HttpOnly; Secure; Path=\/; SameSite=Strict; Max-Age=300$/);
    const data = await response.json();
    assert.deepEqual(Object.keys(data).sort(), ['client_id','nonce']);
    assert.equal(data.client_id, client);
    return { nonce: data.nonce, cookie: header.split(';')[0] };
  };
  const finish = async (challenge, claims = {}, key = signingKey) => {
    const now = Math.floor(Date.now() / 1000);
    const credential = await new SignJWT({
      iss: 'https://accounts.google.com', aud: client, sub: '10000000001', email: config.GOOGLE_OWNER_EMAIL,
      email_verified: true, nonce: challenge.nonce, iat: now, exp: now + 600, ...claims
    }).setProtectedHeader({ alg: 'RS256', kid: 'test' }).sign(key);
    return call('/google/finish', { credential }, challenge.cookie);
  };
  return { DB, env, call, owner, start, finish };
}
const session = res => res.headers.getSetCookie().find(s => s.startsWith('ag_session='))?.split(';')[0];

test('disabled or incorrect origin exposes only the original sign-in options', async t => {
  const { env, call } = await fixture(t);
  for (const override of [{GOOGLE_CLIENT_ID:''}, {GOOGLE_LOGIN_ORIGIN:''}, {GOOGLE_OWNER_EMAIL:''},
    {GOOGLE_OWNER_EMAIL:'anyone@example.test'}, {GOOGLE_OWNER_EMAIL:'*@gmail.com'}, {GOOGLE_LOGIN_ORIGIN:'https://wrong.test'}]) {
    Object.assign(env, config, override);
    assert.equal((await (await call('/status')).json()).google_sign_in, undefined);
    assert.equal((await call('/google/start', {})).status, 404);
  }
  Object.assign(env, config);
  for (const host of ['http://workspace.example.test','https://attacker.test'])
    assert.equal((await call('/google/start', {}, null, { host, from: host })).status, 404);
});
test('only the exact sign-in document allows the Google JS client', async t => {
  const { call } = await fixture(t);
  const page = await call('/google/login');
  assert.equal(page.status, 200);
  assert.equal(page.headers.get('cache-control'),'no-store');
  assert.match(page.headers.get('content-security-policy'), /accounts\.google\.com\/gsi\/client/);
  assert.doesNotMatch(await page.text(), /gmail\.com|access_key|agent-invite/);
  for (const path of ['/status','/google/start','/google/login/','/me']) {
    const response = await call(path);
    assert.doesNotMatch(response.headers.get('content-security-policy'), /google\.com/);
    assert.doesNotMatch(await response.text(), /gmail\.com/);
  }
});
test('cross-origin start and finish, missing cookie, swapped nonce and stale challenge fail', async t => {
  const { call, start, finish } = await fixture(t);
  const bad = { from: 'https://other.test' };
  assert.equal((await call('/google/start', {}, null, bad)).status,403);
  const a = await start(), b = await start();
  assert.equal((await call('/google/finish', {}, a.cookie, bad)).status,403);
  assert.equal((await finish({ ...a, cookie: '' })).status,410);
  assert.equal((await finish({ ...a, cookie: b.cookie })).status,401);
  assert.equal((await finish({ ...a, cookie: a.cookie.replace(/=\d+\./,'=1000000000.') })).status,410);
});
test('invalid signature, issuer, audience, presenter, time, nonce or subject never creates a session', async t => {
  const { DB, start, finish } = await fixture(t);
  const a = await start(), now = Math.floor(Date.now() / 1000);
  assert.equal((await finish(a, {}, wrongKey)).status,401);
  for (const claims of [{iss:'https://example.test'}, {aud:'wrong'}, {aud:[client,'extra']}, {azp:'another'},
    {exp:now-1}, {iat:now-3600}, {iat:now+600}, {nonce:undefined}, {nonce:'wrong'}, {sub:''}, {sub:undefined}])
    assert.equal((await finish(a,claims)).status,401);
  assert.equal(DB.sqlite.prepare('SELECT count(*) n FROM google_owner_bindings').get().n,0);
});
test('unapproved, unverified and non-personal identities cannot claim the first sign-in', async t => {
  const { DB, start, finish } = await fixture(t);
  const a = await start();
  for (const claims of [{email:'other.fixture@gmail.com'}, {email_verified:false}, {email_verified:'true'}, {hd:'example.test'}])
    assert.equal((await finish(a,claims)).status,403);
  assert.equal(DB.sqlite.prepare('SELECT count(*) n FROM google_owner_bindings').get().n,0);
  assert.equal(DB.sqlite.prepare("SELECT count(*) n FROM tokens WHERE kind='session'").get().n,0);
});
test('only the existing active owner can be opened, never created or reactivated', async t => {
  const fresh = await fixture(t, false);
  assert.equal((await fresh.finish(await fresh.start())).status,403);
  assert.equal(fresh.DB.sqlite.prepare('SELECT count(*) n FROM principals').get().n,0);
  const { DB, start, finish } = await fixture(t);
  DB.sqlite.exec("UPDATE principals SET active=0");
  assert.equal((await finish(await start())).status,403);
});
test('approved account restores the same owner in a persistent HttpOnly cookie and logout revokes it', async t => {
  const { owner, call, start, finish, DB } = await fixture(t);
  const res = await finish(await start(), {email:config.GOOGLE_OWNER_EMAIL.toUpperCase()});
  assert.equal(res.status,200);
  assert.deepEqual(await res.json(), {ok:true});
  assert.match(res.headers.getSetCookie()[0], /HttpOnly; SameSite=Strict; Path=\/; Max-Age=34560000; Secure/);
  assert.match(res.headers.getSetCookie()[1], /Max-Age=0/);
  const cookie = session(res), me = await call('/me',null,cookie);
  assert.equal((await me.json()).principal.id,owner.principal.id);
  assert.equal(session(me),cookie);
  assert.equal(DB.sqlite.prepare('SELECT count(*) n FROM principals').get().n,1);
  assert.equal((await call('/session',{},cookie,{method:'DELETE'})).status,200);
  assert.equal((await call('/me',null,cookie)).status,401);
});
test('two concurrent submissions, including a delayed replay, create exactly one session', async t => {
  const { DB, start, finish } = await fixture(t);
  const a = await start();
  assert.deepEqual((await Promise.all([finish(a),finish(a)])).map(r=>r.status).sort(),[200,403]);
  assert.equal((await finish(a)).status,403);
  assert.equal(DB.sqlite.prepare('SELECT count(*) n FROM google_browser_sessions').get().n,1);
});
test('subject is pinned across logins even for the same verified address', async t => {
  const { start, finish } = await fixture(t);
  assert.equal((await finish(await start())).status,200);
  assert.equal((await finish(await start(),{sub:'12345678999'})).status,403);
  assert.equal((await finish(await start())).status,200);
});
test('disabling the Google policy or deleting its binding leaves ordinary access unaffected', async t => {
  const { DB, owner, env, call, start, finish } = await fixture(t);
  const ordinary = session(await call('/session',{access_key:owner.access_key}));
  const google = session(await finish(await start()));
  env.GOOGLE_OWNER_EMAIL = '';
  assert.equal((await call('/me',null,google)).status,401);
  assert.equal((await call('/me',null,ordinary)).status,200);
  Object.assign(env,config);
  DB.sqlite.exec('DELETE FROM google_owner_bindings');
  assert.equal((await call('/me',null,google)).status,401);
  assert.equal((await call('/me',null,ordinary)).status,200);
});
