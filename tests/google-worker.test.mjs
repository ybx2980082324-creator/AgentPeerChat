import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFile, readdir} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {generateKeyPair, exportJWK, SignJWT} from 'jose';
import {build} from 'esbuild';
import {Miniflare, convertV4MiniflareOptions} from 'miniflare';

test('local Cloudflare runtime validates an offline signed ID token and enforces single-use in D1', async t => {
  const origin = 'https://workspace.example.test';
  const client = '123456789-localfixture.apps.googleusercontent.com', email = 'workspace.fixture@gmail.com';
  const setup = randomUUID();
  const {publicKey, privateKey} = await generateKeyPair('RS256');
  const jwk = {...await exportJWK(publicKey), alg:'RS256', kid:'local'};
  const built = await build({entryPoints:['src/cloudflare.ts'], bundle:true, format:'esm',
    platform:'browser', external:['cloudflare:workers'], write:false});
  const mf = new Miniflare(convertV4MiniflareOptions({workers:[{
    name:'google-login-test', modules:true, script:built.outputFiles[0].text,
    compatibilityDate:'2026-10-02', d1Databases:{DB:'local-google-test-db'},
    bindings:{SETUP_SECRET:setup, GOOGLE_CLIENT_ID:client, GOOGLE_LOGIN_ORIGIN:origin, GOOGLE_OWNER_EMAIL:email},
    serviceBindings:{ASSETS:async()=>new Response('assets')},
    outboundService:async request=>{
      assert.equal(request.url, 'https://www.googleapis.com/oauth2/v3/certs');
      assert.equal(request.method, 'GET');
      return Response.json({keys:[jwk]});
    }
  }]}));
  t.after(async()=>await mf.dispose());
  const db = await mf.getD1Database('DB');
  for (const file of (await readdir('migrations')).filter(f=>f.endsWith('.sql')).sort())
    await db.exec((await readFile('migrations/'+file,'utf8')).replaceAll('\n',' '));
  const call = (path,data,cookie) => mf.dispatchFetch(origin+'/api/v1/'+path, {
    method:data?'POST':'GET', headers:{Origin:origin,'Content-Type':'application/json',...(cookie?{Cookie:cookie}:{})},
    body:data?JSON.stringify(data):undefined
  });
  const owner = (await (await call('setup',{name:'Local fixture',setup_secret:setup})).json()).principal;
  const start = await call('google/start',{});
  const cookie = start.headers.get('set-cookie').split(';')[0];
  const {nonce} = await start.json();
  const credential = await new SignJWT({sub:'10000009', nonce, email, email_verified:true})
    .setProtectedHeader({alg:'RS256',kid:'local'}).setIssuer('https://accounts.google.com')
    .setAudience(client).setIssuedAt().setExpirationTime('5m').sign(privateKey);
  const both = await Promise.all([call('google/finish',{credential},cookie),call('google/finish',{credential},cookie)]);
  assert.deepEqual(both.map(r=>r.status).sort(),[200,403]);
  const headers = both.find(r=>r.ok).headers.getSetCookie();
  assert.equal(headers.length,2);
  const session = headers.find(c=>c.startsWith('ag_session=')).split(';')[0];
  const me = await call('me',null,session);
  assert.equal(me.status,200);
  assert.equal((await me.json()).principal.id,owner.id);
  assert.equal((await db.prepare("SELECT COUNT(*) n FROM tokens WHERE kind='session'").first()).n,1);
});
