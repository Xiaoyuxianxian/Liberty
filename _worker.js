/**
 * Liberty Forum - Cloudflare Worker（加固版）
 * ---------------------------------------------------------------
 * 相对上一版的改动（都围绕“别让陌生人把整站数据拿走/改掉”）：
 *
 *  1. 写接口 /api/state POST 现在会校验 Origin：只接受本站来源的请求。
 *     浏览器里的第三方页面（CSRF）拿不到数据也写不进去。
 *  2. 请求体上限 2MB，防止有人往 KV 里灌垃圾把存储撑爆。
 *  3. POST 时剔除请求体里的 __codes 字段（以前客户端可以顺手改掉别人的验证码）。
 *  4. /api/verifycode 默认关闭（返回 410）。新版前端已经全部走 EmailJS，
 *     这个接口没人用了；它原来在没配 Resend 时会**直接把验证码返回给调用者**，
 *     等于谁都能“验证”任意邮箱。真要重新启用，把环境变量 ENABLE_VERIFYCODE 设为 1。
 *  5. 所有响应补 X-Content-Type-Options: nosniff、no-store。
 *
 * ---------------------------------------------------------------
 * 绑定 / 环境变量（Cloudflare → 项目 → Settings）：
 *   KV namespace binding:  FORUM_KV
 *   可选环境变量：
 *     ENABLE_VERIFYCODE = 1                开启旧的验证码接口（默认关闭）
 *     ALLOWED_ORIGINS   = https://a.com,https://b.com   额外允许的来源
 *     RESEND_API_KEY / RESEND_FROM / SITE  同上一版（仅开启 verifycode 时用得上）
 * ---------------------------------------------------------------
 * ⚠️ 仍然存在的架构限制（前端代码改不了的部分）：
 *   /api/state 的 GET 必须公开，因为全站数据就是这样同步的，
 *   所以任何人拿到地址仍能读到全站内容（含用户邮箱与密码哈希）。
 *   要真正安全，必须把“登录态 + 写权限”搬到服务端（会话 Cookie + 服务端校验），
 *   那是下一步的工程量，不是改几行能解决的。
 * ---------------------------------------------------------------
 */

const STATE_KEY = 'forum:state';
const CODE_TTL = 5 * 60;
const MAX_BODY = 2 * 1024 * 1024;   // 2MB

function getKV(env) { return env && env.FORUM_KV; }
function getResendKey(env) { return env && env.RESEND_API_KEY; }
function getResendFrom(env) { return (env && env.RESEND_FROM) || 'Liberty Forum <onboarding@resend.dev>'; }
function getSite(env) { return (env && env.SITE) || 'https://liberty-forum.pages.dev'; }

const BASE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff'
};

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: BASE_HEADERS });
}

function genCode() { return String(Math.floor(100000 + Math.random() * 900000)); }

/* ---------- 来源校验：只放行本站（或显式白名单）的写请求 ---------- */
function originAllowed(request, env) {
  const origin = request.headers.get('Origin') || '';
  // 没有 Origin 的请求（curl、服务端脚本）无法证明来源。
  // 浏览器发起的跨域写一定会带 Origin，所以这里对“无 Origin”放行是为了兼容脚本化部署；
  // 想更严格可以把下面这行改成 return false。
  if (!origin) return true;

  const host = new URL(request.url).host;
  if (origin === 'https://' + host || origin === 'http://' + host) return true;

  const extra = String((env && env.ALLOWED_ORIGINS) || '')
    .split(',').map(s => s.trim()).filter(Boolean);
  return extra.includes(origin);
}

/* ---------- KV 读写 ---------- */
async function readState(env) {
  const kv = getKV(env); if (!kv) return {};
  try { const txt = await kv.get(STATE_KEY); return txt ? JSON.parse(txt) : {}; } catch (e) { return {}; }
}
async function writeState(env, state) {
  const kv = getKV(env); if (!kv) return false;
  try {
    if (JSON.stringify(state).length > 20 * 1024 * 1024) return false;  // KV 单值上限 25MB
    await kv.put(STATE_KEY, JSON.stringify(state));
    return true;
  } catch (e) { return false; }
}

/* ---------- Resend（仅 verifycode 开启时使用） ---------- */
async function sendResendEmail(env, { to, subject, html, text }) {
  const apiKey = getResendKey(env);
  if (!apiKey) return { ok: false, reason: 'no_key' };
  const res = await fetch('https://api.resend.com/emails', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + apiKey, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: getResendFrom(env), to: [to], subject, html, text })
  });
  if (!res.ok) { const b = await res.text().catch(() => ''); throw new Error('Resend ' + res.status + ': ' + b); }
  return { ok: true, data: await res.json() };
}

function emailHTML(env, { code, target }) {
  return `<div style="font-family:-apple-system,Segoe UI,Roboto,sans-serif;max-width:480px;margin:0 auto;padding:24px;color:#1f2937">
    <h2 style="color:#7c3aed">Liberty Forum</h2>
    <p>你好，你的 ${target} 正在请求登录/注册验证码：</p>
    <div style="font-size:32px;font-weight:800;letter-spacing:6px;color:#7c3aed;background:#f3f0ff;padding:12px;border-radius:12px;text-align:center;margin:16px 0">${code}</div>
    <p style="color:#6b7280;font-size:13px">该验证码 5 分钟内有效。若非本人操作，请忽略。</p>
    <p style="color:#9ca3af;font-size:12px">${getSite(env)}</p>
  </div>`;
}

async function saveCode(env, type, target, code) {
  const map = await readState(env);
  map.__codes = map.__codes || {};
  map.__codes[type + ':' + target] = { code, expire: Date.now() + CODE_TTL * 1000 };
  await writeState(env, map);
}
async function checkCode(env, type, target, code) {
  const map = await readState(env);
  const c = (map.__codes && map.__codes[type + ':' + target]) || null;
  if (!c) return { ok: false, error: '验证码不存在或已过期' };
  if (Date.now() > c.expire) return { ok: false, error: '验证码已过期，请重新获取' };
  if (c.code !== String(code)) return { ok: false, error: '验证码错误' };
  delete map.__codes[type + ':' + target];
  await writeState(env, map);
  return { ok: true };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    // ---- CORS 预检：只回应本站 ----
    if (method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: { 'Access-Control-Allow-Methods': 'GET,POST', 'Access-Control-Allow-Headers': 'Content-Type' }
      });
    }

    // ---- /api/state ----
    if (path === '/api/state') {
      if (method === 'GET') {
        const state = await readState(env);
        const { __codes, ...publicState } = state;
        return json({ ok: true, state: publicState });
      }

      if (method === 'POST') {
        if (!originAllowed(request, env)) {
          return json({ ok: false, error: '来源不被允许' }, 403);
        }
        if (!getKV(env)) return json({ ok: false, error: 'KV 未绑定（请绑定 FORUM_KV）' }, 500);

        let raw = '';
        try {
          raw = await request.text();
        } catch (e) {
          return json({ ok: false, error: '读取请求体失败' }, 400);
        }
        if (raw.length > MAX_BODY) return json({ ok: false, error: '数据过大（上限 2MB）' }, 413);

        let body;
        try { body = JSON.parse(raw); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }

        const incoming = (body && body.state) || {};
        delete incoming.__codes;                       // 客户端不许改验证码表
        const cur = await readState(env);
        const { __codes, ...safeCur } = cur;
        // 合并时把服务端自己的 __codes 原样带回，否则每次写入都会把验证码表清空
        const merged = { ...safeCur, ...incoming };
        if (__codes) merged.__codes = __codes;
        const ok = await writeState(env, merged);
        return json({ ok, state: incoming });
      }

      return json({ error: 'Method Not Allowed' }, 405);
    }

    // ---- /api/verifycode ：默认关闭 ----
    if (path === '/api/verifycode') {
      if (!(env && env.ENABLE_VERIFYCODE === '1')) {
        return json({ ok: false, error: '该接口已停用（前端已改用 EmailJS）' }, 410);
      }
      if (method !== 'POST') return json({ error: 'Method Not Allowed' }, 405);
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);

      let body = {};
      try { body = await request.json(); } catch (e) {}
      const action = body.action;
      const type = body.type;
      const target = String(body.target || '').trim();

      if (action === 'send') {
        if (!target) return json({ ok: false, error: '缺少 target' });
        if (type === 'phone' && !/^1[3-9]\d{9}$/.test(target)) return json({ ok: false, error: '手机号格式错误' });
        if (type === 'email' && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(target)) return json({ ok: false, error: '邮箱格式错误' });

        const code = genCode();
        await saveCode(env, type, target, code);

        if (type === 'email' && getResendKey(env)) {
          try {
            await sendResendEmail(env, {
              to: target,
              subject: 'Liberty Forum - 邮箱验证码',
              html: emailHTML(env, { code, target }),
              text: `你的 Liberty Forum 验证码是 ${code}（5 分钟内有效）`
            });
            return json({ ok: true, demo: false, message: '邮件已发送' });
          } catch (e) {
            // 注意：不再把验证码随失败响应返回，避免任何人直接拿到码
            return json({ ok: false, error: '邮件发送失败，请稍后再试' }, 502);
          }
        }
        // 没有配置 Resend 时不再回传验证码（旧版这样做等于把码公开）
        return json({ ok: false, error: '发信服务未配置，暂时无法发送验证码' }, 503);
      }

      if (action === 'verify') {
        const code = (body.code || '').trim();
        if (!code) return json({ ok: false, error: '请输入验证码' });
        const r = await checkCode(env, type, target, code);
        return json(r.ok ? { valid: true } : { valid: false, error: r.error });
      }

      return json({ error: 'action 必须为 send 或 verify' }, 400);
    }

    // 其它路径交给静态资源
    return env && env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not Found', { status: 404 });
  }
};
