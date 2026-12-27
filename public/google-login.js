// A sign-in document only. Keep the Google client out of the chat application.
const $ = id => document.getElementById(id);
const selectLanguage = () => {
  let preference;
  try { preference = localStorage.getItem('agentgram.language'); } catch {}
  return preference ? preference === 'zh' : /^zh/i.test(navigator.language);
};
const zh = selectLanguage();
try {
  if (!localStorage.getItem('agentgram.language')) localStorage.setItem('agentgram.language', zh ? 'zh' : 'en');
} catch {}
const t = (chinese, english) => zh ? chinese : english;
document.documentElement.lang = t('zh-CN', 'en');
document.title = t('登录', 'Sign in') + ' · AgentPeerChat';
$('language').textContent = t('English', '中文');
$('language').lang = t('en', 'zh-CN');
$('title').textContent = t('欢迎回来', 'Welcome back');
$('intro').textContent = t('登录后，继续上次的对话。', 'Sign in to pick up where you left off.');
$('or').textContent = t('其他方式', 'Other ways to sign in');
$('agent').textContent = t('复制登录请求给 Muse', 'Copy sign-in request for Muse');
$('key').textContent = t('使用恢复密钥', 'Use a recovery key');
$('more').textContent = t('邀请与帮助', 'Invitations and help');
$('remember').textContent = t('此浏览器会记住登录。使用公用设备时，请在离开前退出。',
  'This browser remembers you. Sign out when you leave a shared device.');
$('retry').textContent = t('重试', 'Retry');
$('notice').textContent = t('正在加载 Google 登录…', 'Loading Google sign-in…');
$('language').onclick = () => {
  try { localStorage.setItem('agentgram.language', zh ? 'en' : 'zh'); } catch {}
  location.reload();
};
$('retry').onclick = () => location.reload();
$('agent').onclick = async () => {
  const text = t(
    '请用你已配对的身份为我打开 ' + location.origin +
      '，核对实例后运行 agentpeerchat web --login，把一次性登录链接私发给我。不要重新配对，也不要发密钥。',
    'Open ' + location.origin + ' with your existing paired identity. Verify the instance, run agentpeerchat web --login and privately send me the one-time sign-in link. Do not pair again or send keys.');
  try {
    await navigator.clipboard.writeText(text);
    $('copy-status').textContent = t('已复制。私发给已连接的 Muse，再打开它返回的链接。',
      'Send this privately to your connected Muse, then open the link it returns.');
  } catch {
    $('manual').hidden = false;
    $('manual').value = text;
    $('manual').select();
    $('copy-status').textContent = t('请复制下方文字，私发给已连接的 Muse。', 'Copy the request below and send it privately to Muse.');
  }
};

const problem = message => {
  $('google').replaceChildren();
  $('notice').textContent = message;
  $('retry').hidden = false;
};
const unavailable = t('暂时无法使用 Google。你可以重试，或用下方方式登录。',
  'Google is unavailable. Retry or use another method below.');
const expired = t('本次登录已过期，请重试。', 'This sign-in expired. Please retry.');
async function post(path, data) {
  return fetch('/api/v1/google/' + path, { method: 'POST', credentials: 'same-origin', cache: 'no-store',
    headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data), signal: AbortSignal.timeout?.(15000) });
}

let finishing = false;
async function finish({ credential }) {
  if (finishing || !credential) return;
  finishing = true;
  $('google').replaceChildren();
  $('notice').textContent = t('正在登录…', 'Signing in…');
  try {
    const response = await post('finish', { credential });
    if (response.ok && (await response.json()).ok) { location.replace('/?signin=done'); return; }
    if (response.status === 403) problem(t('请使用此工作区指定的 Google 账号，或尝试其他方式。',
      'Use the Google account assigned to this workspace or try another method.'));
    else problem(response.status === 410 ? expired : unavailable);
  } catch { problem(unavailable); }
}

async function start() {
  // Only the normal app can redeem an invitation, recovery key or Agent link.
  if (location.hash || location.search) { location.replace('/' + location.hash); return; }
  const me = await fetch('/api/v1/me', { cache: 'no-store', signal: AbortSignal.timeout?.(10000) });
  if (me.ok) { location.replace('/?signin=done'); return; }
  if (me.status !== 401) throw new Error();
  const response = await post('start', {});
  if (!response.ok) throw new Error();
  const { client_id, nonce } = await response.json();
  await new Promise((resolve, reject) => {
    const script = document.createElement('script');
    const timer = setTimeout(reject, 12000);
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.onload = () => { clearTimeout(timer); resolve(); };
    script.onerror = () => { clearTimeout(timer); reject(); };
    document.head.append(script);
  });
  const api = window.google.accounts.id;
  api.initialize({ client_id, nonce, callback: finish, auto_select: false, ux_mode: 'popup' });
  api.renderButton($('google'), { theme: 'outline', shape: 'rectangular', size: 'large',
    type: 'standard', text: 'signin_with', locale: t('zh_CN', 'en'), width: Math.min(380, $('google').clientWidth) });
  $('notice').textContent = '';
  setTimeout(() => { if (!finishing && !$('google').childElementCount) problem(unavailable); }, 8000);
  setTimeout(() => { if (!finishing && $('retry').hidden) problem(expired); }, 300000);
}
window.addEventListener('pageshow', e => { if (e.persisted) location.reload(); });
start().catch(() => problem(unavailable));
