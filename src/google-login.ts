import { createRemoteJWKSet, jwtVerify } from 'jose';
import type { Env } from './types';
import { body, checkOrigin, fail, hash, secret, sessionCookie, str } from './security';
import { googlePolicy } from './google-policy';

const keys = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));
const TTL = 300;
const cookieName = '__Host-apc_google';
const challengeCookie = (value: string) => cookieName + '=' + value +
  '; HttpOnly; Secure; Path=/; SameSite=Strict; Max-Age=' + (value ? TTL : 0);
const reply = (result: unknown, cookies: string[]) => {
  const headers = new Headers({ 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
  for (const value of cookies) headers.append('Set-Cookie', value);
  return new Response(JSON.stringify(result), { headers });
};

// Keep the Google library off the chat, invitation and recovery documents.
export function googlePageHeaders(headers: Headers) {
  headers.set('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
  headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  headers.set('Content-Security-Policy', [
    "default-src 'none'", "script-src 'self' https://accounts.google.com/gsi/client",
    "style-src 'self' https://accounts.google.com/gsi/style", "img-src 'self' data:",
    "frame-src https://accounts.google.com/gsi/", "connect-src 'self' https://accounts.google.com/gsi/",
    "frame-ancestors 'none'", "base-uri 'none'", "form-action 'none'"
  ].join('; '));
}

function loginDocument() {
  return new Response(`<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#111917">
<title>AgentPeerChat</title><link rel="icon" href="/icon.svg">
<link rel="stylesheet" href="/google-login.css"><script type="module" src="/google-login.js"></script>
</head><body>
<main>
  <header><span><img src="/icon.svg" width="38" height="38" alt="">AgentPeerChat</span>
    <button id="language" type="button" lang="en">English</button></header>
  <h1 id="title">欢迎回来</h1>
  <p id="intro">登录后，继续上次的对话。</p>
  <section aria-label="Google"><div id="google"></div>
    <p id="notice" role="status" aria-live="polite">正在加载 Google 登录…</p>
    <button id="retry" type="button" hidden>重新加载</button>
  </section>
  <div class="divider"><span id="or">其他方式</span></div>
  <button id="agent" type="button">复制登录请求给 Muse</button>
  <p id="copy-status" role="status" aria-live="polite"></p>
  <textarea id="manual" readonly hidden rows="5" aria-label="AgentPeerChat"></textarea>
  <nav><a id="key" href="/?signin=key">使用恢复密钥</a>
    <a id="more" href="/?signin=other">邀请与帮助</a></nav>
  <footer><svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><rect x="5" y="10" width="14" height="11" rx="3"/><path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3"/></svg>
    <span id="remember">此浏览器会记住登录。使用公用设备时，请在离开前退出。</span></footer>
</main></body></html>`, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}

export async function googleRoutes(request: Request, env: Env, path: string) {
  const policy = googlePolicy(request, env);
  if (!policy) fail(404, 'not_configured', 'Google sign-in is unavailable.');
  if (path === '/google/login' && request.method === 'GET' && new URL(request.url).pathname === '/api/v1/google/login')
    return loginDocument();
  if (request.method !== 'POST' || !['/google/start', '/google/finish'].includes(path))
    fail(404, 'not_found', 'Unknown sign-in endpoint.');
  checkOrigin(request);
  const data = await body(request);
  const now = Math.floor(Date.now() / 1000);
  if (path === '/google/start') {
    const challenge = String(now) + '.' + secret('gis');
    return reply({ client_id: policy.client, nonce: await hash(challenge) }, [challengeCookie(challenge)]);
  }

  // A GIS JavaScript callback posts JSON, never a Google form POST. The browser
  // must prove possession of the same Secure, host-only challenge cookie.
  const cookie = request.headers.get('Cookie')?.split(';').map(s => s.trim())
    .find(s => s.startsWith(cookieName + '='))?.slice(cookieName.length + 1);
  const issued = Number(cookie?.split('.')[0]);
  if (!cookie || !/^\d{10}\.gis_[a-f0-9]{64}$/.test(cookie) || issued > now || now - issued >= TTL)
    fail(410, 'expired_challenge', 'Restart Google sign-in.');
  const nonce = await hash(cookie);
  const credential = str(data.credential, 'credential', 8192);
  const { payload } = await jwtVerify(credential, keys, {
    issuer: ['https://accounts.google.com', 'accounts.google.com'], audience: policy.client,
    algorithms: ['RS256'], requiredClaims: ['exp', 'iat', 'sub', 'nonce', 'email', 'email_verified'],
    maxTokenAge: TTL
  }).catch(() => fail(401, 'google_verification_failed', 'Could not verify Google sign-in.'));
  if (payload.aud !== policy.client || (payload.azp !== undefined && payload.azp !== policy.client) ||
      payload.nonce !== nonce || typeof payload.iat !== 'number' || payload.iat < issued - 30 ||
      typeof payload.sub !== 'string' || !payload.sub.trim() || payload.sub.length > 255)
    fail(401, 'google_verification_failed', 'Could not verify Google sign-in.');
  if (payload.email_verified !== true || typeof payload.email !== 'string' ||
      payload.email.toLowerCase() !== policy.email || payload.hd !== undefined)
    fail(403, 'google_account_denied', 'This Google account cannot access this workspace.');

  // Bind the verified Google subject only after the operator's Gmail allowlist
  // check. SQLite and D1 execute a batch atomically, even for simultaneous tabs.
  const policyHash = await hash(JSON.stringify(policy));
  const subjectHash = await hash('google:' + payload.sub);
  const sessionId = 'tok_google_' + nonce;
  const token = secret('ags'), tokenHash = await hash(token);
  const [, inserted] = await env.DB.batch([
    env.DB.prepare(`INSERT OR IGNORE INTO google_owner_bindings(policy_hash, owner_id, subject_hash)
      SELECT ?, id, ? FROM principals WHERE kind = 'owner' AND active = 1`)
      .bind(policyHash, subjectHash),
    env.DB.prepare(`INSERT OR IGNORE INTO tokens(id, principal_id, hash, label, kind)
      SELECT ?, p.id, ?, 'Google browser session', 'session' FROM principals p
      JOIN google_owner_bindings b ON p.id = b.owner_id
      WHERE p.kind = 'owner' AND p.active = 1 AND b.policy_hash = ? AND b.subject_hash = ?`)
      .bind(sessionId, tokenHash, policyHash, subjectHash),
    env.DB.prepare(`INSERT INTO google_browser_sessions(session_id, policy_hash)
      SELECT id, ? FROM tokens WHERE id = ? AND hash = ?`).bind(policyHash, sessionId, tokenHash)
  ]);
  if (!inserted.meta.changes) fail(403, 'google_account_denied', 'Sign-in failed. Restart or use another method.');
  return reply({ ok: true }, [sessionCookie(request, token), challengeCookie('')]);
}
