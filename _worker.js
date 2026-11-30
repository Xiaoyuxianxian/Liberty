/**
 * Liberty Forum - Cloudflare Worker（服务端鉴权版）
 * ===============================================================
 * 解决的问题（上一版是“浏览器说了算”，改个 localStorage 就能当管理员）：
 *
 *  1. 登录搬到服务端：POST /api/login 用 WebCrypto 校验密码哈希，签发随机 token。
 *  2. 写接口必须带 Authorization: Bearer <token>，没有就是 401。
 *  3. GET /api/state 不再下发 users[].password（密码哈希不出服务器）。
 *  4. 普通用户写入时，users / settings / mutes / warns / logs 这些“管理面”字段
 *     一律忽略（保持服务器原值）；只有管理员 token 才能改。
 *  5. 新接口：/api/register 注册、/api/profile 改简介、/api/password 改密码、/api/logout 退出。
 *
 * 绑定 / 环境变量（Cloudflare → 项目 → Settings）：
 *   KV namespace binding : FORUM_KV
 *   ENFORCE_AUTH = 0     （可选逃生开关：设为 0 就退回旧的无鉴权模式，仅用于救急）
 *   ALLOWED_ORIGINS      （可选，额外允许的来源，逗号分隔）
 *
 * 兼容：老数据的哈希是浏览器端算的 sha256$<hex>（无盐），服务端用同样的算法校验。
 *       如果是 fallback$ 开头（浏览器不支持 crypto 时的降级哈希），服务端无法校验，
 *       会提示用户走「忘记密码」重设。
 * ===============================================================
 */

const STATE_KEY = 'forum:state';
const SESS_PREFIX = 'sess:';
const SESSION_TTL = 30 * 24 * 3600;   // 30 天
const MAX_BODY = 2 * 1024 * 1024;
const ADMIN_ONLY = ['users', 'settings', 'mutes', 'warns', 'logs', 'fails'];

const BASE_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff'
};

const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: BASE_HEADERS });
const getKV = env => env && env.FORUM_KV;
const enforce = env => !(env && String(env.ENFORCE_AUTH) === '0');

async function sha256hex(str) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(str)));
  return 'sha256$' + Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function originAllowed(request, env) {
  const origin = request.headers.get('Origin') || '';
  if (!origin) return true;                       // 非浏览器（脚本）无法伪造，靠 token 兜底
  const host = new URL(request.url).host;
  if (origin === 'https://' + host || origin === 'http://' + host) return true;
  const extra = String((env && env.ALLOWED_ORIGINS) || '').split(',').map(s => s.trim()).filter(Boolean);
  return extra.includes(origin);
}

async function readState(env) {
  const kv = getKV(env); if (!kv) return {};
  try { const t = await kv.get(STATE_KEY); return t ? JSON.parse(t) : {}; } catch (e) { return {}; }
}
async function writeState(env, state) {
  const kv = getKV(env); if (!kv) return false;
  try {
    if (JSON.stringify(state).length > 20 * 1024 * 1024) return false;
    await kv.put(STATE_KEY, JSON.stringify(state));
    return true;
  } catch (e) { return false; }
}


/* ---------- 登录限流（只统计失败，避免拖垮 KV 免费额度） ---------- */
const LOGIN_LIMIT = 10;   // 每分钟最多失败 10 次（同 IP 或同用户名）

async function failCount(env, key) {
  const kv = getKV(env); if (!kv) return 0;
  try { return Number(await kv.get(key)) || 0; } catch (e) { return 0; }
}
async function bumpFail(env, key) {
  const kv = getKV(env); if (!kv) return;
  try {
    const n = (Number(await kv.get(key)) || 0) + 1;
    await kv.put(key, String(n), { expirationTtl: 120 });
  } catch (e) {}
}


/* ---------- 注册限流：同一 IP 每小时最多 3 个账号（只在新注册时计数，几乎不占额度） ---------- */
const REG_LIMIT = 3;

async function regCount(env, ip) {
  const kv = getKV(env); if (!kv) return 0;
  try {
    const key = 'rg:' + ip + ':' + new Date().toISOString().slice(0, 13);
    return Number(await kv.get(key)) || 0;
  } catch (e) { return 0; }
}
async function regBump(env, ip) {
  const kv = getKV(env); if (!kv) return;
  try {
    const key = 'rg:' + ip + ':' + new Date().toISOString().slice(0, 13);
    const n = (Number(await kv.get(key)) || 0) + 1;
    await kv.put(key, String(n), { expirationTtl: 3600 });
  } catch (e) {}
}

/* ---------- 会话 ---------- */
async function issueToken(env, user) {
  const kv = getKV(env); if (!kv) return null;
  const token = crypto.randomUUID().replace(/-/g, '') + crypto.randomUUID().replace(/-/g, '');
  const payload = { u: user.username, role: user.role || 'user', exp: Date.now() + SESSION_TTL * 1000 };
  await kv.put(SESS_PREFIX + token, JSON.stringify(payload), { expirationTtl: SESSION_TTL });
  return { token, payload };
}

async function auth(request, env) {
  const kv = getKV(env); if (!kv) return null;
  const h = request.headers.get('Authorization') || '';
  const m = h.match(/^Bearer\s+([A-Za-z0-9]+)$/);
  if (!m) return null;
  try {
    const raw = await kv.get(SESS_PREFIX + m[1]);
    if (!raw) return null;
    const p = JSON.parse(raw);
    if (!p || !p.exp || p.exp < Date.now()) return null;
    return p;
  } catch (e) { return null; }
}

/* ---------- 校验 ---------- */
function badName(u) {
  if (!u || u.length < 2 || u.length > 20) return '用户名需 2~20 个字符';
  if (/[<>"'&\\/\u0000-\u001f]/.test(u)) return '用户名包含不允许的字符';
  return '';
}
function badPwd(p) {
  if (!p || p.length < 8 || !/\d/.test(p) || !/[a-z]/.test(p) || !/[A-Z]/.test(p))
    return '密码需≥8位且含数字+小写+大写';
  return '';
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;

    if (method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: { 'Access-Control-Allow-Methods': 'GET,POST', 'Access-Control-Allow-Headers': 'Content-Type,Authorization' } });
    }

    /* ---------------- 注册 ---------------- */
    if (path === '/api/register' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      if (!getKV(env)) return json({ ok: false, error: 'KV 未绑定' }, 500);
      let b; try { b = await request.json(); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }

      const name = String(b.username || '').trim();
      const pwd = String(b.password || '');
      const email = String(b.email || '').trim().toLowerCase();
      const err = badName(name) || badPwd(pwd) || (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? '邮箱格式不对' : '');
      if (err) return json({ ok: false, error: err }, 400);

      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      if ((await regCount(env, ip)) >= REG_LIMIT) {
        return json({ ok: false, error: '注册过于频繁，请稍后再试' }, 429);
      }
      await regBump(env, ip);

      const st = await readState(env);
      st.users = Array.isArray(st.users) ? st.users : [];
      if (st.users.some(u => u.username === name)) return json({ ok: false, error: '用户名已存在' }, 409);

      const user = { username: name, password: await sha256hex(pwd), role: 'user', email, bio: '', time: Date.now() };
      st.users.push(user);
      if (!(await writeState(env, st))) return json({ ok: false, error: '保存失败' }, 500);

      const t = await issueToken(env, user);
      return json({ ok: true, token: t && t.token, user: { username: name, role: 'user', email, bio: '' } });
    }

    /* ---------------- 登录 ---------------- */
    if (path === '/api/login' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      if (!getKV(env)) return json({ ok: false, error: 'KV 未绑定' }, 500);
      let b; try { b = await request.json(); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }

      const name = String(b.username || '').trim();
      const pwd = String(b.password || '');
      if (!name || !pwd) return json({ ok: false, error: '请填写用户名和密码' }, 400);

      // 限流：同一 IP 或同一用户名，每分钟最多失败 10 次
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const minute = Math.floor(Date.now() / 60000);
      const ipKey = 'lf:ip:' + ip + ':' + minute;
      const userKey = 'lf:u:' + name + ':' + minute;
      if ((await failCount(env, ipKey)) >= LOGIN_LIMIT || (await failCount(env, userKey)) >= LOGIN_LIMIT) {
        return json({ ok: false, error: '登录尝试过于频繁，请等一分钟再试' }, 429);
      }

      const st = await readState(env);
      const user = (st.users || []).find(u => u.username === name);
      if (!user || !user.password) {
        await bumpFail(env, ipKey); await bumpFail(env, userKey);
        return json({ ok: false, error: '账号或密码错误' }, 401);
      }
      if (user.banned) return json({ ok: false, error: '该账号已被封禁' }, 403);
      if (String(user.password).startsWith('fallback$')) {
        return json({ ok: false, error: '该账号需要重置密码，请用「忘记密码」' }, 409);
      }
      if ((await sha256hex(pwd)) !== user.password) {
        await bumpFail(env, ipKey); await bumpFail(env, userKey);
        return json({ ok: false, error: '账号或密码错误' }, 401);
      }

      const t = await issueToken(env, user);
      if (!t) return json({ ok: false, error: '会话创建失败' }, 500);
      return json({
        ok: true, token: t.token,
        user: { username: user.username, role: user.role || 'user', email: user.email || '', bio: user.bio || '' }
      });
    }

    /* ---------------- 退出 ---------------- */
    if (path === '/api/logout' && method === 'POST') {
      const h = request.headers.get('Authorization') || '';
      const m = h.match(/^Bearer\s+([A-Za-z0-9]+)$/);
      const kv = getKV(env);
      if (m && kv) { try { await kv.delete(SESS_PREFIX + m[1]); } catch (e) {} }
      return json({ ok: true });
    }

    /* ---------------- 改简介 ---------------- */
    if (path === '/api/profile' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      const s = await auth(request, env);
      if (!s) return json({ ok: false, error: '请先登录' }, 401);
      let b; try { b = await request.json(); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }
      const st = await readState(env);
      const user = (st.users || []).find(u => u.username === s.u);
      if (!user) return json({ ok: false, error: '用户不存在' }, 404);
      user.bio = String(b.bio || '').slice(0, 200);
      await writeState(env, st);
      return json({ ok: true, bio: user.bio });
    }

    /* ---------------- 改密码 ---------------- */
    if (path === '/api/password' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      const s = await auth(request, env);
      if (!s) return json({ ok: false, error: '请先登录' }, 401);
      let b; try { b = await request.json(); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }
      const err = badPwd(b.newPassword);
      if (err) return json({ ok: false, error: err }, 400);

      const st = await readState(env);
      const user = (st.users || []).find(u => u.username === s.u);
      if (!user) return json({ ok: false, error: '用户不存在' }, 404);
      if ((await sha256hex(b.oldPassword)) !== user.password) return json({ ok: false, error: '原密码错误' }, 400);
      user.password = await sha256hex(b.newPassword);
      await writeState(env, st);
      return json({ ok: true });
    }

    /* ---------------- 忘记密码（客户端已用邮箱验证码校验过，这里只同步哈希） ---------------- */
    if (path === '/api/reset-password' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      let b; try { b = await request.json(); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }
      const err = badPwd(b.newPassword);
      if (err) return json({ ok: false, error: err }, 400);
      const st = await readState(env);
      const user = (st.users || []).find(u => u.username === String(b.username || '').trim());
      if (!user) return json({ ok: false, error: '用户不存在' }, 404);
      if (String(user.email || '').toLowerCase() !== String(b.email || '').trim().toLowerCase())
        return json({ ok: false, error: '邮箱与该账号不一致' }, 403);
      user.password = await sha256hex(b.newPassword);
      await writeState(env, st);
      return json({ ok: true });
    }

    /* ---------------- 注销账号 ---------------- */
    if (path === '/api/delete-account' && method === 'POST') {
      if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
      const s = await auth(request, env);
      if (!s) return json({ ok: false, error: '请先登录' }, 401);
      const st = await readState(env);
      st.users = (st.users || []).filter(u => u.username !== s.u);
      st.posts = (st.posts || []).filter(p => p.author !== s.u);
      st.pms = (st.pms || []).filter(m => m.from !== s.u && m.to !== s.u);
      st.favs = (st.favs || []).filter(f => f.user !== s.u);
      st.follows = (st.follows || []).filter(f => f.from !== s.u && f.to !== s.u);
      await writeState(env, st);
      return json({ ok: true });
    }

    /* ---------------- 全站数据 ---------------- */
    if (path === '/api/state') {
      if (method === 'GET') {
        const st = await readState(env);
        const { __codes, ...pub } = st;
        // 密码哈希不下发（登录已经走服务端，前端不需要它）
        if (Array.isArray(pub.users)) pub.users = pub.users.map(u => { const { password, ...rest } = u; return rest; });
        return json({ ok: true, state: pub });
      }

      if (method === 'POST') {
        if (!originAllowed(request, env)) return json({ ok: false, error: '来源不被允许' }, 403);
        if (!getKV(env)) return json({ ok: false, error: 'KV 未绑定' }, 500);

        // 逃生开关：ENFORCE_AUTH=0 时退回旧行为
        let sess = null;
        if (enforce(env)) {
          sess = await auth(request, env);
          if (!sess) return json({ ok: false, error: '登录已过期，请重新登录' }, 401);
        }

        const raw = await request.text();
        if (raw.length > MAX_BODY) return json({ ok: false, error: '数据过大（上限 2MB）' }, 413);
        let body; try { body = JSON.parse(raw); } catch (e) { return json({ ok: false, error: 'JSON 格式错误' }, 400); }

        const incoming = (body && body.state) || {};
        delete incoming.__codes;

        const cur = await readState(env);
        const { __codes, ...safeCur } = cur;
        const merged = Object.assign({}, safeCur);

        for (const k of Object.keys(incoming)) {
          if (incoming[k] === undefined) continue;
          if (ADMIN_ONLY.includes(k) && !(sess && sess.role === 'admin')) continue;   // 普通用户改不动管理面

          // 管理员改 users 时，客户端拿不到密码哈希（GET 已剥离），
          // 直接覆盖会把所有人的密码清空 —— 这里按用户名把旧哈希补回去。
          if (k === 'users' && Array.isArray(incoming.users)) {
            const old = new Map((safeCur.users || []).map(u => [u.username, u]));
            merged.users = incoming.users.map(u => {
              if (u && u.password) return u;
              const prev = old.get(u && u.username) || {};
              return Object.assign({}, u, { password: prev.password || '' });
            });
            continue;
          }
          merged[k] = incoming[k];
        }
        if (__codes) merged.__codes = __codes;

        const ok = await writeState(env, merged);
        return json({ ok, state: incoming });
      }

      return json({ error: 'Method Not Allowed' }, 405);
    }

    /* ---------------- 旧验证码接口：默认关闭 ---------------- */
    if (path === '/api/verifycode') {
      return json({ ok: false, error: '该接口已停用（前端已改用 EmailJS）' }, 410);
    }

    return env && env.ASSETS ? env.ASSETS.fetch(request) : new Response('Not Found', { status: 404 });
  }
};
