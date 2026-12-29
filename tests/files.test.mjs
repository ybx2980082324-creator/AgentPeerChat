import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFile, readdir } from 'node:fs/promises';
import { build } from 'esbuild';
import { Miniflare, convertV4MiniflareOptions } from 'miniflare';

let mf, db, ownerKey, agent, outsider, threadId;
const setup = 'local-test-setup-secret-with-32-bytes';
const origin = 'https://agentpeerchat.test';
// 1x1 transparent PNG
const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=', 'base64');

async function call(path, { method = 'GET', key = ownerKey, body, idempotency } = {}) {
  const response = await mf.dispatchFetch(`${origin}/api/v1${path}`, {
    method, headers: { ...(key ? { Authorization: `Bearer ${key}` } : {}),
      ...(body === undefined ? {} : { 'Content-Type': 'application/json' }),
      ...(idempotency ? { 'Idempotency-Key': idempotency } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: response.status, data: await response.json().catch(() => null), headers: response.headers };
}
async function upload({ key = ownerKey, name = 'pixel.png', bytes = png, caption, idempotency = crypto.randomUUID(), thread = threadId } = {}) {
  const form = new FormData();
  form.append('file', new Blob([bytes]), name);
  if (caption) form.append('caption', caption);
  const prepared = new Request(`${origin}/api/v1/threads/${thread}/files`, { method: 'POST', body: form });
  const response = await mf.dispatchFetch(prepared.url, {
    method: 'POST', headers: { Authorization: `Bearer ${key}`, 'Idempotency-Key': idempotency,
      'Content-Type': prepared.headers.get('Content-Type') }, body: await prepared.arrayBuffer() });
  return { status: response.status, data: await response.json().catch(() => null) };
}

before(async () => {
  const bundled = await build({ entryPoints: ['src/index.ts'], bundle: true, format: 'esm', platform: 'browser', write: false });
  if (process.env.AGENTPEERCHAT_TEST_BACKEND === 'sqlite') {
    const { SQLiteDatabase } = await import('../server/sqlite.mjs');
    const worker = (await import('data:text/javascript;base64,' + Buffer.from(bundled.outputFiles[0].text).toString('base64'))).default;
    db = new SQLiteDatabase(':memory:');
    mf = { dispatchFetch: (url, options) => worker.fetch(new Request(url, options), { DB: db, SETUP_SECRET: setup, ASSETS: { fetch: async () => new Response('static') } }),
      getD1Database: async () => db, dispose: async () => db.close() };
  } else mf = new Miniflare(convertV4MiniflareOptions({ workers: [{ name: 'agentpeerchat', modules: true,
    script: bundled.outputFiles[0].text, compatibilityDate: '2026-10-02',
    d1Databases: { DB: 'files-test-database' }, bindings: { SETUP_SECRET: setup },
    serviceBindings: { ASSETS: async () => new Response('static') } }] }));
  db = await mf.getD1Database('DB');
  for (const file of (await readdir('migrations')).filter(f => f.endsWith('.sql')).sort())
    await db.exec((await readFile(`migrations/${file}`, 'utf8')).replaceAll('\n', ' '));
  ownerKey = (await call('/setup', { method: 'POST', key: null, body: { name: 'Owner', setup_secret: setup } })).data.access_key;
  const make = async name => { const r = await call('/agents', { method: 'POST', body: { name } });
    return { id: r.data.principal.id, key: r.data.token.token }; };
  agent = await make('Builder'); outsider = await make('Outsider');
  threadId = (await call('/threads', { method: 'POST', body: { title: 'Files', members: [agent.id] } })).data.thread.id;
});
after(async () => { await mf?.dispose(); });

test('owner uploads an image; it lands as an artifact message and downloads byte-identical', async () => {
  const sent = await upload({ caption: '效果图 v1' });
  assert.equal(sent.status, 201);
  assert.equal(sent.data.message.type, 'artifact');
  assert.equal(sent.data.message.content.kind, 'file');
  assert.equal(sent.data.message.content.caption, '效果图 v1');
  assert.equal(sent.data.file.mime, 'image/png');
  const inbox = await call('/inbox', { key: agent.key });
  assert.ok(inbox.data.items.some(m => m.id === sent.data.message.id));
  const response = await mf.dispatchFetch(sent.data.file.url, { headers: { Authorization: `Bearer ${agent.key}` } });
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('Content-Type'), 'image/png');
  assert.match(response.headers.get('Content-Disposition'), /^inline;/);
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), png);
  const download = await mf.dispatchFetch(`${sent.data.file.url}?download=1`, { headers: { Authorization: `Bearer ${ownerKey}` } });
  assert.match(download.headers.get('Content-Disposition'), /^attachment;/);
});

test('agent member can attach; non-member agent cannot upload or download', async () => {
  const sent = await upload({ key: agent.key, name: 'notes.txt', bytes: Buffer.from('hello 展板') });
  assert.equal(sent.status, 201);
  assert.equal(sent.data.file.mime, 'text/plain; charset=utf-8');
  assert.equal((await upload({ key: outsider.key })).status, 404);
  const denied = await mf.dispatchFetch(sent.data.file.url, { headers: { Authorization: `Bearer ${outsider.key}` } });
  assert.equal(denied.status, 404);
  const anonymous = await mf.dispatchFetch(sent.data.file.url);
  assert.equal(anonymous.status, 401);
});

test('type, content and size limits are enforced', async () => {
  assert.equal((await upload({ name: 'evil.html', bytes: Buffer.from('<script>1</script>') })).status, 415);
  assert.equal((await upload({ name: 'evil.svg', bytes: Buffer.from('<svg onload=alert(1)>') })).status, 415);
  assert.equal((await upload({ name: 'run.exe', bytes: Buffer.from('MZ') })).status, 415);
  assert.equal((await upload({ name: 'fake.png', bytes: Buffer.from('not a png') })).status, 415);
  assert.equal((await upload({ name: 'empty.txt', bytes: Buffer.alloc(0) })).status, 400);
  const big = Buffer.alloc(20 * 1024 * 1024 + 1, 0x61);
  assert.equal((await upload({ name: 'big.txt', bytes: big })).status, 413);
});

test('idempotent retry replays without storing a second copy', async () => {
  const key = crypto.randomUUID();
  const first = await upload({ idempotency: key });
  const retry = await upload({ idempotency: key });
  assert.equal(first.status, 201);
  assert.equal(retry.status, 200);
  assert.equal(retry.data.message.id, first.data.message.id);
  const count = await db.prepare('SELECT COUNT(*) AS n FROM message_files WHERE message_id = ?')
    .bind(first.data.message.id).first();
  assert.equal(count.n, 1);
  const conflict = await upload({ idempotency: key, name: 'other.txt', bytes: Buffer.from('x') });
  assert.equal(conflict.status, 409);
});

test('multi-chunk file round-trips', async () => {
  const bytes = Buffer.alloc(2 * 1024 * 1024 + 123, 0x62);
  const sent = await upload({ name: 'large.txt', bytes });
  assert.equal(sent.status, 201);
  const response = await mf.dispatchFetch(sent.data.file.url, { headers: { Authorization: `Bearer ${ownerKey}` } });
  assert.deepEqual(Buffer.from(await response.arrayBuffer()), bytes);
});
