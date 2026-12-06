// Cloudflare Pages Function — all /api/* routes.
// Bindings needed: DB (D1) and SESSION_SECRET (secret/environment variable).

const ROLES = ['manager', 'cashier', 'kitchen'];
const PAYS = ['現金', '八達通', 'FPS', 'PayMe', '支付寶HK', '微信支付HK', '信用卡', '待付款'];
const SETTLE_PAYS = PAYS.filter((p) => p !== '待付款');
const REASONS = ['客人取消', '落錯單', '食物有問題', '其他'];
const CFG = { menu: ['manager'], stock: ['manager'], cash: ['manager', 'cashier'] };
const CFG_READ = { manager: ['menu', 'stock', 'cash', 'tables', 'table_state'], cashier: ['menu', 'stock', 'cash', 'tables', 'table_state'], kitchen: [] };
const SESSION_SECONDS = 12 * 3600;
const DAY = 86400000;

const enc = new TextEncoder();
const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (c) => c.charCodeAt(0));
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (h) => new Uint8Array(h.match(/../g).map((x) => parseInt(x, 16)));
const hkDay = (t) => new Date(t + 8 * 3600e3).toISOString().slice(0, 10);
const rnd = (x) => Math.round(x * 100) / 100;

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}
const bad = (m, s = 400) => { throw new HttpError(s, m); };

const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });

// ---------- crypto ----------
async function hashPin(pin, saltHex) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: unhex(saltHex), iterations: 100000 }, key, 256);
  return hex(bits);
}
const newSalt = () => hex(crypto.getRandomValues(new Uint8Array(16)));
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
async function hmacKey(secret) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}
async function makeToken(env, staff) {
  const payload = b64u(enc.encode(JSON.stringify({ sid: staff.id, v: staff.salt.slice(0, 8), exp: Math.floor(Date.now() / 1000) + SESSION_SECONDS })));
  const sig = await crypto.subtle.sign('HMAC', await hmacKey(env.SESSION_SECRET), enc.encode(payload));
  return payload + '.' + b64u(sig);
}
async function readToken(env, token) {
  const [payload, sig] = (token || '').split('.');
  if (!payload || !sig) return null;
  try {
    const ok = await crypto.subtle.verify('HMAC', await hmacKey(env.SESSION_SECRET), unb64u(sig), enc.encode(payload));
    if (!ok) return null;
    const p = JSON.parse(new TextDecoder().decode(unb64u(payload)));
    return p.exp > Date.now() / 1000 ? p : null;
  } catch { return null; }
}
const cookieHeader = (token, maxAge) =>
  `pos_s=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;

// ---------- helpers ----------
async function currentStaff(request, env) {
  const m = /(?:^|;\s*)pos_s=([^;]+)/.exec(request.headers.get('cookie') || '');
  const p = await readToken(env, m && m[1]);
  if (!p) return null;
  const s = await env.DB.prepare('SELECT id,name,role,salt FROM staff WHERE id=? AND active=1').bind(p.sid).first();
  if (!s || s.salt.slice(0, 8) !== p.v) return null; // PIN reset or deactivated => session ends
  return s;
}
const me = (s) => ({ id: s.id, name: s.name, role: s.role });
const audit = (db, who, action, detail) =>
  db.prepare('INSERT INTO audit(t,staff,action,detail) VALUES(?,?,?,?)').bind(Date.now(), who, action, detail || '').run();
const need = (s, ...roles) => { if (!s) bad('請先登入', 401); if (!roles.includes(s.role)) bad('冇權限做呢個操作', 403); };
const validPin = (p) => typeof p === 'string' && /^\d{4,8}$/.test(p);
const validName = (n) => typeof n === 'string' && n.trim().length >= 1 && n.trim().length <= 20 && !/[<>&"'`]/.test(n);

function cleanOrder(b, staff) {
  if (!b || !Array.isArray(b.items) || b.items.length < 1 || b.items.length > 60) bad('訂單冇餐點');
  const items = b.items.map((i) => {
    const q = Number(i.q), p = Number(i.p);
    if (typeof i.n !== 'string' || i.n.length > 40 || !Number.isInteger(q) || q < 1 || q > 99 || !Number.isFinite(p) || p < 0 || p > 100000) bad('餐點資料有問題');
    return {
      id: Number(i.id) || 0, n: i.n, p: rnd(p), q,
      notes: (Array.isArray(i.notes) ? i.notes : []).slice(0, 8).map(String).map((x) => x.slice(0, 20)),
      ch: (Array.isArray(i.ch) ? i.ch : []).slice(0, 12).map((c) => ({ n: String(c.n).slice(0, 40), p: rnd(Number(c.p) || 0) })),
    };
  });
  const table = String(b.table || '').slice(0, 8);
  if (!table) bad('冇枱號');
  if (!PAYS.includes(b.pay)) bad('付款方式唔啱');
  const sub = rnd(items.reduce((s, i) => s + i.p * i.q, 0));
  const sv = b.svc && table !== '外賣' ? Math.round(sub) / 10 : 0; // 10% service charge, same rule as the client
  const total = rnd(sub + sv);
  let cash = null;
  if (b.pay === '現金' && b.cash != null) {
    cash = Number(b.cash);
    if (!Number.isFinite(cash) || cash < total) cash = null;
  }
  const dd = (Array.isArray(b.dd) ? b.dd : []).slice(0, 60)
    .map((r) => ({ n: String(r.n).slice(0, 40), a: Number(r.a) }))
    .filter((r) => Number.isFinite(r.a));
  return { table, items, sub, sv, total, pay: b.pay, cash, dd, done: false, by: staff.name, byId: staff.id };
}

// QR ordering protection settings (stored in kv key 'qr_security'; missing fields fall back to these defaults)
const QR_DEFAULTS = { paused: false, confirm: true, requireOpen: false, maxQty: 40, maxTotal: 3000, maxPendingTable: 3, maxPendingAll: 25, openHours: 4 };
async function loadQrSecurity(DB) {
  const r = await DB.prepare("SELECT v FROM kv WHERE k='qr_security'").first();
  let saved = {};
  try { saved = r ? JSON.parse(r.v) : {}; } catch { saved = {}; }
  return { ...QR_DEFAULTS, ...saved };
}

// ---------- order lifecycle (explicit state machine) ----------
// An order is in exactly ONE state:   pending -> cooking -> ready      (void is terminal, reachable from any state)
//   pending  QR order waiting for staff confirmation (kitchen cannot see it)
//   cooking  confirmed / POS order, kitchen has not marked it done
//   ready    kitchen marked it done
//   void     voided or rejected
// Payment ('待付款' = unpaid) is a separate axis and never changes the state above.
// ORDER_CAN lists the states each action is legal from; every endpoint must agree with this table.
const orderState = (o) => (o.void ? 'void' : o.pending ? 'pending' : o.done ? 'ready' : 'cooking');
const ORDER_CAN = {
  confirm: ['pending'], reject: ['pending'], done: ['cooking', 'ready'], pay: ['cooking', 'ready'], void: ['pending', 'cooking', 'ready'],
};
const canDo = (action, o) => ORDER_CAN[action].includes(orderState(o));

// ---------- tables (floor plan list + per-table state) ----------
// kv 'tables'      = { list: ['1','2',...] }              master list of dining tables (changed only through /api/tables/*)
// kv 'table_state' = { '5': { clearedAt, openUntil } }    when the table was last cleared / opened for QR ordering
const TABLE_RE = /^[\p{L}\p{N}-]{1,12}$/u;
const DEFAULT_TABLES = ['1', '2', '3', '4', '5', '6', '7', '8'];
const natSort = (a, b) => String(a).localeCompare(String(b), 'zh-HK', { numeric: true });
async function getKv(DB, k, def) {
  const r = await DB.prepare('SELECT v FROM kv WHERE k=?').bind(k).first();
  try { return r ? JSON.parse(r.v) : def; } catch { return def; }
}
const putKv = (DB, k, v, who, now) =>
  DB.prepare('INSERT INTO kv(k,v,u,who) VALUES(?,?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who').bind(k, JSON.stringify(v), now, who).run();
async function ensureTables(DB, who, now) {
  const have = await DB.prepare("SELECT 1 AS x FROM kv WHERE k='tables'").first();
  if (have) return;
  const qr = await getKv(DB, 'qr_tables', []);
  const list = [...new Set([...DEFAULT_TABLES, ...qr.map((x) => x.table)])].sort(natSort);
  await DB.prepare("INSERT OR IGNORE INTO kv(k,v,u,who) VALUES('tables',?,?,?)").bind(JSON.stringify({ list }), now, who).run();
}
// a table counts as occupied if it has a non-void order within the last 12h that is newer than its last clear
async function tableBusy(DB, table, now) {
  const st = await getKv(DB, 'table_state', {});
  const from = Math.max(Number((st[table] || {}).clearedAt || 0), now - 12 * 3600e3);
  const r = await DB.prepare("SELECT COUNT(*) AS n FROM orders WHERE day>=? AND json_extract(data,'$.table')=? AND COALESCE(json_extract(data,'$.void'),0)=0 AND t>?")
    .bind(hkDay(now - DAY), table, from).first();
  return Number(r && r.n || 0) > 0;
}

const stripForKitchen = (o) => ({
  id: o.id, no: o.no, t: o.t, ct: o.confirmedAt || null, by: o.by || null, src: o.source || null, cb: o.confirmedBy || null, table: o.table, done: !!o.done, void: !!o.void,
  items: o.items.map((i) => ({ n: i.n, q: i.q, notes: i.notes || [], ch: (i.ch || []).map((c) => ({ n: c.n })) })),
});
const rowToOrder = (r) => ({ id: r.id, t: r.t, ...JSON.parse(r.data) });

async function ensureBackup(env, now) {
  const day = hkDay(now);
  const have = await env.DB.prepare('SELECT 1 AS x FROM backups WHERE day=?').bind(day).first();
  if (have) return;
  const rows = (await env.DB.prepare('SELECT k,v FROM kv').all()).results;
  const snap = {}; rows.forEach((r) => { snap[r.k] = JSON.parse(r.v); });
  await env.DB.prepare('INSERT OR IGNORE INTO backups(day,data,t) VALUES(?,?,?)').bind(day, JSON.stringify(snap), now).run();
  await env.DB.prepare('DELETE FROM backups WHERE day NOT IN (SELECT day FROM backups ORDER BY day DESC LIMIT 30)').run();
}

// CSRF defence in depth (the session cookie is already SameSite=Strict).
// Some browsers send the literal string "null" as Origin (e.g. with Referrer-Policy: no-referrer, sandboxed or in-app browsers);
// that must not crash the API. "null" is accepted unless the browser itself says the request is cross-site.
function originAllowed(request, url) {
  const o = request.headers.get('origin');
  if (!o) return true;
  if (o === 'null') {
    const site = request.headers.get('sec-fetch-site');
    return !site || site === 'same-origin' || site === 'none';
  }
  try { return new URL(o).host === url.host; } catch { return false; }
}

// ---------- diagnostics: GET /api/health (no login needed; reveals only pass/fail, timings and error text) ----------
async function health(env) {
  const checks = [];
  const run = async (name, fn) => {
    const t0 = Date.now();
    try { const detail = await fn(); checks.push({ name, ok: true, ms: Date.now() - t0, ...(detail ? { detail } : {}) }); }
    catch (e) { checks.push({ name, ok: false, ms: Date.now() - t0, error: String((e && e.message) || e).slice(0, 200) }); }
  };
  await run('DB binding', async () => { if (!env.DB) throw new Error('missing D1 binding "DB"'); });
  await run('DB read', async () => { const r = await env.DB.prepare('SELECT COUNT(*) AS n FROM staff').first(); return 'staff=' + r.n; });
  await run('DB tables', async () => {
    const need = ['audit', 'backups', 'counters', 'kv', 'orders', 'staff'];
    const have = (await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table'").all()).results.map((x) => x.name);
    const miss = need.filter((n) => !have.includes(n));
    if (miss.length) throw new Error('missing tables: ' + miss.join(', '));
  });
  await run('SESSION_SECRET', async () => { if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 16) throw new Error('not set, or shorter than 16 characters'); });
  await run('session token', async () => { const t = await makeToken(env, { id: 0, salt: '00000000' }); if (!(await readToken(env, t))) throw new Error('token did not verify'); });
  await run('PIN hashing', async () => { await hashPin('0000', '00'.repeat(16)); });
  await run('R2 images (optional)', async () => { if (!env.IMAGES) throw new Error('binding "IMAGES" missing: menu photos disabled'); });
  return json({ ok: checks.filter((c) => !c.name.includes('optional')).every((c) => c.ok), version: '2.5', time: new Date().toISOString(), checks });
}

// ---------- main handler ----------
export async function onRequest(ctx) {
  const { request, env } = ctx;
  try {
    if (request.method === 'GET' && new URL(request.url).pathname.replace(/\/+$/, '') === '/api/health') return await health(env);
    if (!env.DB) bad('伺服器未設定 D1 資料庫(DB)', 500);
    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 16) bad('伺服器未設定 SESSION_SECRET(至少 16 字元)', 500);
    const url = new URL(request.url);
    const method = request.method;
    if (method !== 'GET' && !originAllowed(request, url)) bad('Origin 唔啱', 403);
    const seg = url.pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
    const isMenuImageUpload = seg[0] === 'menu-images' && method === 'POST';
    const body = method === 'GET' || method === 'HEAD' || isMenuImageUpload ? {} : await request.json().catch(() => ({}));
    const DB = env.DB;
    const now = Date.now();

    // ----- public: me / setup / login / logout -----
    if (seg[0] === 'me' && method === 'GET') {
      const s = await currentStaff(request, env);
      if (s) return json({ me: me(s) });
      const n = (await DB.prepare('SELECT COUNT(*) AS n FROM staff').first()).n;
      const staff = n ? (await DB.prepare('SELECT id,name FROM staff WHERE active=1 ORDER BY name').all()).results : [];
      return json({ me: null, setup: n === 0, staff });
    }
    if (seg[0] === 'setup' && method === 'POST') {
      const n = (await DB.prepare('SELECT COUNT(*) AS n FROM staff').first()).n;
      if (n > 0) bad('已經設定過', 403);
      if (!validName(body.name) || !validPin(body.pin)) bad('名稱要 1–20 字,PIN 要 4–8 位數字');
      const salt = newSalt();
      const r = await DB.prepare('INSERT INTO staff(name,role,pin_hash,salt,created_at) VALUES(?,?,?,?,?) RETURNING id,name,role,salt')
        .bind(body.name.trim(), 'manager', await hashPin(body.pin, salt), salt, now).first();
      await audit(DB, r.name, 'setup', '建立第一個店長帳戶');
      return json({ me: me(r) }, 200, { 'set-cookie': cookieHeader(await makeToken(env, r), SESSION_SECONDS) });
    }
    if (seg[0] === 'login' && method === 'POST') {
      const s = await DB.prepare('SELECT * FROM staff WHERE id=? AND active=1').bind(Number(body.id)).first();
      if (!s || !validPin(body.pin)) bad('PIN 唔啱', 401);
      if (s.locked_until > now) bad(`嘗試太多次,請 ${Math.ceil((s.locked_until - now) / 60000)} 分鐘後再試`, 429);
      if (!safeEq(await hashPin(body.pin, s.salt), s.pin_hash)) {
        const fails = s.fails + 1;
        if (fails >= 5) await DB.prepare('UPDATE staff SET fails=0,locked_until=? WHERE id=?').bind(now + 5 * 60000, s.id).run();
        else await DB.prepare('UPDATE staff SET fails=? WHERE id=?').bind(fails, s.id).run();
        await audit(DB, s.name, 'login_fail', '');
        bad(fails >= 5 ? '嘗試太多次,已鎖定 5 分鐘' : 'PIN 唔啱', 401);
      }
      await DB.prepare('UPDATE staff SET fails=0,locked_until=0 WHERE id=?').bind(s.id).run();
      await audit(DB, s.name, 'login', s.role);
      return json({ me: me(s) }, 200, { 'set-cookie': cookieHeader(await makeToken(env, s), SESSION_SECONDS) });
    }
    if (seg[0] === 'logout' && method === 'POST') {
      return json({ ok: true }, 200, { 'set-cookie': cookieHeader('', 0) });
    }

    // Public menu image delivery from Cloudflare R2
    if (seg[0] === 'public' && seg[1] === 'images' && seg.length === 3 && method === 'GET') {
      if (!env.IMAGES) bad('伺服器未設定 R2 圖片儲存(IMAGES)', 500);
      if (!/^[a-f0-9-]{36}\.(jpg|png|webp)$/.test(seg[2])) bad('圖片不存在', 404);
      const object = await env.IMAGES.get('menu/' + seg[2]);
      if (!object) bad('圖片不存在', 404);
      return new Response(object.body, { headers: { 'content-type': object.httpMetadata?.contentType || 'application/octet-stream', 'cache-control': 'public, max-age=86400', 'etag': object.httpEtag || '' } });
    }

    // ----- public QR ordering (no staff session; table is authenticated by an unguessable token) -----
    if (seg[0] === 'public' && seg[1] === 'menu' && method === 'GET') {
      const token = url.searchParams.get('token') || '';
      const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_tables'").first();
      const tables = row ? JSON.parse(row.v) : [];
      const table = tables.find((x) => x.token === token && x.active);
      if (!table) bad('QR Code 無效或已停用', 404);
      const security = await loadQrSecurity(DB);
      if (security.paused) bad('餐廳暫停 QR 自助點餐，請通知店員', 503);
      const menuRow = await DB.prepare("SELECT v FROM kv WHERE k='menu'").first();
      if (!menuRow) bad('餐牌尚未設定', 503);
      const cfg = JSON.parse(menuRow.v);
      const menu = (cfg.menu || []).map((m) => { const { rec, ...item } = m; return { ...item, opts: (m.opts || []).map((g) => ({ ...g, ch: (g.ch || []).map((c) => { const { rec, ...choice } = c; return choice; }) })) }; });
      return json({ table: table.table, menu, cats: cfg.cats || [], notes: cfg.notes || [], serviceRate: 10, confirm: security.confirm, open: !security.requireOpen || Number(table.openUntil || 0) > now });
    }
    if (seg[0] === 'public' && seg[1] === 'orders' && method === 'POST') {
      const token = String(body.token || '');
      const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_tables'").first();
      const tables = row ? JSON.parse(row.v) : [];
      const table = tables.find((x) => x.token === token && x.active);
      if (!table) bad('QR Code 無效或已停用', 404);
      const security = await loadQrSecurity(DB);
      if (security.paused) bad('餐廳暫停 QR 自助點餐，請通知店員', 503);
      if (security.requireOpen && !(Number(table.openUntil || 0) > now)) bad('這張枱尚未開枱，請通知店員協助開枱後再落單。', 403);
      if (!Array.isArray(body.items) || body.items.length < 1 || body.items.length > 30) bad('請選擇餐點');
      const menuRow = await DB.prepare("SELECT v FROM kv WHERE k='menu'").first();
      if (!menuRow) bad('餐牌尚未設定', 503);
      const cfg = JSON.parse(menuRow.v), menu = cfg.menu || [], allowedNotes = cfg.notes || [];
      const items = [], ddMap = {};
      const addRecipe = (recipe, qty) => (recipe || []).forEach((r) => { const n=String(r.n||'').slice(0,40), a=Number(r.a); if(n && Number.isFinite(a) && a>0) ddMap[n]=(ddMap[n]||0)+a*qty; });
      for (const raw of body.items) {
        const m = menu.find((x) => String(x.id) === String(raw.id));
        const q = Number(raw.q);
        if (!m || m.off || !Number.isInteger(q) || q < 1 || q > 20) bad('餐點已停售或數量不正確');
        if (m.sch && m.sch.f && m.sch.t) { const hk = new Date(now + 8 * 3600e3), minute = hk.getUTCHours()*60 + hk.getUTCMinutes(), day = hk.getUTCDay(), mins = (v) => { const [h,mm]=v.split(':').map(Number); return h*60+mm; }, from=mins(m.sch.f), to=mins(m.sch.t); if ((m.sch.d||[]).length && !m.sch.d.includes(day)) bad('此餐點目前不在供應日'); if (from<=to ? (minute<from||minute>=to) : (minute<from&&minute>=to)) bad('此餐點目前不在供應時段'); }
        const choices = Array.isArray(raw.choices) ? raw.choices : [];
        const selected = [];
        for (let gi=0; gi<(m.opts||[]).length; gi++) {
          const group=m.opts[gi], indexes=Array.isArray(choices[gi])?choices[gi]:[];
          if (group.req && !indexes.length) bad('請完成必選項目：'+group.g);
          if (new Set(indexes.map(Number)).size !== indexes.length) bad('選項不可重複：'+group.g);
          if (!group.m && indexes.length>1) bad('選項不正確：'+group.g);
          for (const ix of indexes) {
            if (!Number.isInteger(Number(ix)) || Number(ix)<0 || Number(ix)>=(group.ch||[]).length) bad('選項不正確');
            const choice=group.ch[Number(ix)];
            selected.push({n:String(choice.n).slice(0,40),p:rnd(Number(choice.p)||0),rec:choice.rec||[]});
          }
        }
        const notes=(Array.isArray(raw.notes)?raw.notes:[]).filter((n)=>allowedNotes.includes(n)).slice(0,8).map((n)=>String(n).slice(0,20));
        const price=rnd(Number(m.p)||0)+selected.reduce((sum,c)=>sum+c.p,0);
        addRecipe(m.rec,q);
        selected.forEach((c)=>{const linked=menu.find((x)=>x.n===c.n);addRecipe(c.rec&&c.rec.length?c.rec:(linked&&linked.rec)||[],q)});
        items.push({id:Number(m.id)||0,n:String(m.n).slice(0,40),p:price,q,notes,ch:selected.map((c)=>({n:c.n,p:c.p}))});
      }
      const dd=Object.entries(ddMap).map(([n,a])=>({n,a:rnd(a)}));
      // Per-order caps (quantity and amount incl. service charge)
      const totalQty = items.reduce((s2, i) => s2 + i.q, 0);
      const orderSub = rnd(items.reduce((s2, i) => s2 + i.p * i.q, 0));
      if (totalQty > security.maxQty) bad(`單次最多 ${security.maxQty} 件餐點，如需更多請通知店員。`);
      if (orderSub * 1.1 > security.maxTotal) bad(`單次金額上限為 $${security.maxTotal}，請通知店員協助。`);
      // QR abuse protection: stable request IDs, per-table throttling and duplicate-basket warning.
      await DB.prepare(`CREATE TABLE IF NOT EXISTS qr_security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL, table_name TEXT NOT NULL,
        created_at INTEGER NOT NULL, status TEXT NOT NULL, detail TEXT DEFAULT '',
        request_id TEXT UNIQUE, fingerprint TEXT, order_id INTEGER
      )`).run();
      const requestId = String(body.requestId || crypto.randomUUID());
      if (!/^[a-f0-9-]{36}$/i.test(requestId)) bad('訂單識別碼不正確');
      const tokenHash = hex(await crypto.subtle.digest('SHA-256', enc.encode(token)));
      const prior = await DB.prepare('SELECT order_id FROM qr_security_events WHERE request_id=? AND token_hash=?').bind(requestId, tokenHash).first();
      if (prior && prior.order_id) {
        const existing = await DB.prepare('SELECT id,t,data FROM orders WHERE id=?').bind(prior.order_id).first();
        if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
      }
      if (prior) bad('訂單正在處理，請勿重複提交；如未見訂單，請通知店員', 409);
      if (security.confirm) {
        const pend = await DB.prepare("SELECT COUNT(*) AS n, SUM(CASE WHEN json_extract(data,'$.table')=? THEN 1 ELSE 0 END) AS t FROM orders WHERE day=? AND json_extract(data,'$.pending')=1 AND COALESCE(json_extract(data,'$.void'),0)=0")
          .bind(table.table, hkDay(now)).first();
        const tableN = Number(pend?.t || 0), allN = Number(pend?.n || 0);
        if (tableN >= security.maxPendingTable || allN >= security.maxPendingAll) {
          await DB.prepare("INSERT INTO qr_security_events(token_hash,table_name,created_at,status,detail) VALUES(?,?,?,'pending_limit',?)")
            .bind(tokenHash, table.table, now, tableN >= security.maxPendingTable ? '同一枱待確認訂單過多' : '全店待確認訂單過多').run();
          await audit(DB,'QR安全防護','qr_pending_limit',`枱${table.table} 待確認:本枱${tableN} 全店${allN}`);
          bad(tableN >= security.maxPendingTable ? '這張枱已有訂單等待店員確認，請稍候或通知店員。' : '目前待確認訂單太多，請通知店員協助。', 429);
        }
      }
      const fingerprint = JSON.stringify(items.map((i) => ({ id: i.id, q: i.q, choices: i.ch.map((x) => x.n), notes: i.notes })).sort((a,b) => a.id-b.id));
      const duplicate = await DB.prepare("SELECT id FROM qr_security_events WHERE token_hash=? AND fingerprint=? AND status='accepted' AND created_at>? ORDER BY id DESC LIMIT 1")
        .bind(tokenHash, fingerprint, now - 30000).first();
      if (duplicate && !body.confirmDuplicate) {
        await DB.prepare("INSERT INTO qr_security_events(token_hash,table_name,created_at,status,detail,fingerprint) VALUES(?,?,?,'duplicate_warning','30秒內出現相同餐點組合',?)")
          .bind(tokenHash, table.table, now, fingerprint).run();
        await audit(DB,'QR安全防護','qr_duplicate_warning',`枱${table.table} 30秒內相同餐點組合`);
        bad('偵測到這張枱在 30 秒內已送出相同餐點。若確定是另一張新訂單，請再次確認。', 409);
      }
      const counts = await DB.prepare("SELECT SUM(CASE WHEN created_at>? THEN 1 ELSE 0 END) AS minute_count, COUNT(*) AS ten_minute_count FROM qr_security_events WHERE token_hash=? AND status='accepted' AND created_at>?")
        .bind(now - 60000, tokenHash, now - 600000).first();
      if (Number(counts?.minute_count || 0) >= 5 || Number(counts?.ten_minute_count || 0) >= 20) {
        await DB.prepare("INSERT INTO qr_security_events(token_hash,table_name,created_at,status,detail) VALUES(?,?,?,'rate_limited','超出餐枱下單頻率限制')")
          .bind(tokenHash, table.table, now).run();
        await audit(DB,'QR安全防護','qr_rate_limited',`枱${table.table} 下單頻率超出限制`);
        bad('這張枱下單太頻密，請稍等一會或通知店員。', 429);
      }
      const claim = await DB.prepare("INSERT OR IGNORE INTO qr_security_events(token_hash,table_name,created_at,status,detail,request_id,fingerprint) VALUES(?,?,?,'processing','訂單處理中',?,?)")
        .bind(tokenHash, table.table, now, requestId, fingerprint).run();
      if (!claim.meta?.changes) {
        const existingClaim = await DB.prepare('SELECT order_id FROM qr_security_events WHERE request_id=? AND token_hash=?').bind(requestId, tokenHash).first();
        if (existingClaim?.order_id) {
          const existing = await DB.prepare('SELECT id,t,data FROM orders WHERE id=?').bind(existingClaim.order_id).first();
          if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
        }
        bad('訂單正在處理，請勿重複提交；如未見訂單，請通知店員', 409);
      }
      const order=cleanOrder({table:table.table,items,svc:true,pay:'待付款',dd},{name:'QR客人',id:0});
      order.source='QR';
      if (security.confirm) order.pending = true; // held until staff confirms; kitchen cannot see it yet
      const day=hkDay(now);
      const n=(await DB.prepare('INSERT INTO counters(day,n) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET n=n+1 RETURNING n').bind(day).first()).n;
      order.no=String(n).padStart(3,'0');
      const r=await DB.prepare('INSERT INTO orders(day,t,u,data) VALUES(?,?,?,?) RETURNING id').bind(day,now,now,JSON.stringify(order)).first();
      await DB.prepare("UPDATE qr_security_events SET status='accepted',detail=?,order_id=? WHERE request_id=?")
        .bind(`訂單 #${order.no}`, r.id, requestId).run();
      await DB.prepare('DELETE FROM qr_security_events WHERE created_at<?').bind(now - DAY).run();
      await audit(DB,'QR客人','qr_order',`#${order.no} 枱${table.table}${order.pending ? ' 待確認' : ''}`);
      return json({id:r.id,t:now,...order},201);
    }

    // ----- everything below needs a session -----
    const staff = await currentStaff(request, env);
    if (!staff) bad('請先登入', 401);

    // Manager-only menu photo upload (JPEG / PNG / WebP, max 5 MB)
    if (seg[0] === 'menu-images' && method === 'POST') {
      need(staff, 'manager');
      if (!env.IMAGES) bad('伺服器未設定 R2 圖片儲存(IMAGES)', 500);
      const form = await request.formData();
      const file = form.get('file');
      if (!file || typeof file.stream !== 'function') bad('請選擇圖片');
      if (file.size < 1 || file.size > 5 * 1024 * 1024) bad('圖片大小不可超過 5 MB');
      const ext = ({ 'image/jpeg': 'jpg', 'image/png': 'png', 'image/webp': 'webp' })[file.type];
      if (!ext) bad('只支援 JPG、PNG 或 WebP 圖片');
      const key = crypto.randomUUID() + '.' + ext;
      await env.IMAGES.put('menu/' + key, file.stream(), { httpMetadata: { contentType: file.type, cacheControl: 'public, max-age=31536000, immutable' } });
      await audit(DB, staff.name, 'menu_image_upload', key);
      return json({ ok: true, url: '/api/public/images/' + key });
    }

    // sync (polling)
    if (seg[0] === 'sync' && method === 'GET') {
      const since = Number(url.searchParams.get('since')) || 0;
      if (since === 0 && staff.role !== 'kitchen') await ensureTables(DB, staff.name, now);
      const cfg = {};
      const keys = CFG_READ[staff.role];
      if (keys.length) {
        const rows = (await DB.prepare(`SELECT k,v,u FROM kv WHERE u>? AND k IN (${keys.map(() => '?').join(',')})`).bind(since, ...keys).all()).results;
        rows.forEach((r) => { cfg[r.k] = JSON.parse(r.v); });
      }
      let rows;
      if (since === 0) {
        let from;
        if (staff.role === 'kitchen') from = hkDay(now - DAY);
        else if (staff.role === 'manager') from = hkDay(now - 62 * DAY);
        else {
          let base = now - 2 * DAY;
          const st = await DB.prepare("SELECT v FROM kv WHERE k='stock'").first();
          if (st) {
            const bts = (JSON.parse(st.v).stk || []).map((x) => x.bt).filter((x) => x > 0);
            if (bts.length) base = Math.min(base, ...bts);
          }
          from = hkDay(Math.max(base, now - 62 * DAY));
        }
        rows = (await DB.prepare('SELECT id,t,data FROM orders WHERE day>=? ORDER BY t').bind(from).all()).results;
      } else {
        rows = (await DB.prepare('SELECT id,t,data FROM orders WHERE u>? ORDER BY t LIMIT 2000').bind(since).all()).results;
      }
      let orders = rows.map(rowToOrder);
      if (staff.role === 'kitchen') orders = orders.filter((o) => !o.pending).map(stripForKitchen);
      ctx.waitUntil(ensureBackup(env, now).catch(() => {}));
      return json({ now, orders, cfg });
    }

    // orders
    if (seg[0] === 'orders') {
      if (!seg[1] && method === 'POST') {
        need(staff, 'manager', 'cashier');
        const clientRef = String(body.clientRef || '');
        // offline orders keep their original handler; only a manager may sync on behalf of another staff member
        let actor = staff;
        const byId = Number(body.byId);
        if (clientRef && Number.isInteger(byId) && byId > 0 && byId !== staff.id) {
          need(staff, 'manager');
          const orig = await DB.prepare("SELECT id,name FROM staff WHERE id=? AND active=1 AND role IN ('manager','cashier')").bind(byId).first();
          if (!orig) bad('原經手員工已停用或不存在，請由店長重新處理', 409);
          actor = orig;
        }
        const o = cleanOrder(body, actor);
        let orderTime = now;
        if (clientRef) {
          if (!/^[a-f0-9-]{36}$/i.test(clientRef)) bad('離線同步識別碼不正確');
          const requestedTime = Number(body.clientCreatedAt);
          if (!Number.isSafeInteger(requestedTime) || requestedTime > now + 5 * 60000 || requestedTime < now - 30 * DAY) bad('訂單時間不正確');
          orderTime = requestedTime;
          await DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_client_ref ON orders(json_extract(data,'$.clientRef')) WHERE json_extract(data,'$.clientRef') IS NOT NULL").run();
          const existing = await DB.prepare("SELECT id,t,data FROM orders WHERE json_extract(data,'$.clientRef')=?").bind(clientRef).first();
          if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
          o.clientRef = clientRef;
          o.t = orderTime;
          if (body.offline) {
            o.offline = true;
            o.localNo = String(body.localNo || '').replace(/[^A-Za-z0-9-]/g, '').slice(0, 10);
            o.syncedAt = now;
            if (actor.id !== staff.id) o.syncedBy = staff.name;
          }
        }
        const day = hkDay(orderTime);
        const n = (await DB.prepare('INSERT INTO counters(day,n) VALUES(?,1) ON CONFLICT(day) DO UPDATE SET n=n+1 RETURNING n').bind(day).first()).n;
        o.no = String(n).padStart(3, '0');
        let r;
        try {
          r = await DB.prepare('INSERT INTO orders(day,t,u,data) VALUES(?,?,?,?) RETURNING id').bind(day, orderTime, now, JSON.stringify(o)).first();
        } catch (error) {
          if (clientRef) {
            const existing = await DB.prepare("SELECT id,t,data FROM orders WHERE json_extract(data,'$.clientRef')=?").bind(clientRef).first();
            if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
          }
          throw error;
        }
        if (o.offline) await audit(DB, staff.name, 'offline_sync', `#${o.no} ${o.localNo || ''} 枱${o.table} (經手:${o.by})`);
        return json({ id: r.id, t: now, ...o });
      }
      if (!seg[1] && method === 'GET') {
        need(staff, 'manager');
        const f = url.searchParams.get('from'), t = url.searchParams.get('to');
        const re = /^\d{4}-\d\d-\d\d$/;
        if (!re.test(f || '') || !re.test(t || '')) bad('日期格式唔啱');
        const rows = (await DB.prepare('SELECT id,t,data FROM orders WHERE day>=? AND day<=? ORDER BY t LIMIT 20000').bind(f, t).all()).results;
        return json({ orders: rows.map(rowToOrder) });
      }
      const id = Number(seg[1]);
      if (id && seg[2] === 'done' && method === 'POST') {
        const done = !!body.done;
        const r = await DB.prepare("UPDATE orders SET data=json_set(data,'$.done',json(?),'$.doneBy',?),u=? WHERE id=? AND COALESCE(json_extract(data,'$.pending'),0)=0 AND COALESCE(json_extract(data,'$.void'),0)=0 RETURNING id")
          .bind(done ? 'true' : 'false', staff.name, now, id).first();
        if (!r) bad('搵唔到訂單，或訂單已作廢／仍待店員確認', 404);
        return json({ done });
      }
      if (id && seg[2] === 'pay' && method === 'POST') {
        need(staff, 'manager', 'cashier');
        if (!SETTLE_PAYS.includes(body.pay)) bad('付款方式唔啱');
        const row = await DB.prepare('SELECT data FROM orders WHERE id=?').bind(id).first();
        if (!row) bad('搵唔到訂單',404);
        const order = JSON.parse(row.data);
        if (order.source !== 'QR' || order.pay !== '待付款') bad('呢張單唔需要收款');
        if (!canDo('pay', order)) bad(order.void ? '呢張單已經作廢，唔可以收款' : '請先確認呢張 QR 訂單，再收款', 409);
        let cash = null;
        if (body.pay === '現金' && body.cash != null && body.cash !== '') {
          cash = Number(body.cash);
          if (!Number.isFinite(cash) || cash < order.total) bad('收款金額不足');
        }
        const paid = await DB.prepare("UPDATE orders SET data=json_set(data,'$.pay',json(?),'$.cash',json(?),'$.paidBy',?),u=? WHERE id=? AND json_extract(data,'$.pay')='待付款' AND COALESCE(json_extract(data,'$.void'),0)=0 AND COALESCE(json_extract(data,'$.pending'),0)=0 RETURNING id")
          .bind(JSON.stringify(body.pay), cash == null ? 'null' : JSON.stringify(cash), staff.name, now, id).first();
        if (!paid) bad('呢張單已經完成收款，請重新整理訂單',409);
        await audit(DB, staff.name, 'qr_order_paid', `#${order.no} ${body.pay}`);
        return json({ pay: body.pay, cash });
      }
      if (id && seg[2] === 'confirm' && method === 'POST') {
        need(staff, 'manager', 'cashier');
        const row = await DB.prepare('SELECT data FROM orders WHERE id=?').bind(id).first();
        if (!row) bad('搵唔到訂單', 404);
        const o = JSON.parse(row.data);
        if (o.void) bad('呢張單已經作廢', 409);
        if (!o.pending) bad('呢張單已經確認', 409);
        const r = await DB.prepare("UPDATE orders SET data=json_set(data,'$.pending',json('false'),'$.confirmedBy',?,'$.confirmedAt',?),u=? WHERE id=? AND json_extract(data,'$.pending')=1 RETURNING id")
          .bind(staff.name, now, now, id).first();
        if (!r) bad('呢張單已經被處理，請重新整理', 409);
        await audit(DB, staff.name, 'qr_order_confirm', `#${o.no} 枱${o.table}`);
        return json({ pending: false, confirmedBy: staff.name, confirmedAt: now });
      }
      if (id && seg[2] === 'reject' && method === 'POST') {
        need(staff, 'manager', 'cashier');
        const row = await DB.prepare('SELECT data FROM orders WHERE id=?').bind(id).first();
        if (!row) bad('搵唔到訂單', 404);
        const o = JSON.parse(row.data);
        if (o.void) bad('呢張單已經作廢', 409);
        if (!o.pending) bad('呢張單已經確認，如要取消請用作廢', 409);
        // vs:true puts the reserved ingredients back into stock
        const patch = { pending: false, void: true, vt: now, vr: '店員拒絕', vs: true, voidBy: staff.name, approvedBy: staff.name };
        const r = await DB.prepare("UPDATE orders SET data=json_patch(data,?),u=? WHERE id=? AND json_extract(data,'$.pending')=1 RETURNING id")
          .bind(JSON.stringify(patch), now, id).first();
        if (!r) bad('呢張單已經被處理，請重新整理', 409);
        await audit(DB, staff.name, 'qr_order_reject', `#${o.no} 枱${o.table} $${o.total}`);
        return json(patch);
      }
      if (id && seg[2] === 'void' && method === 'POST') {
        need(staff, 'manager', 'cashier');
        if (!REASONS.includes(body.reason)) bad('請揀原因');
        let approver = staff;
        if (staff.role !== 'manager') {
          // cashier needs a manager PIN (supervisor override)
          if (!validPin(body.pin)) bad('需要店長 PIN');
          const recent = (await DB.prepare("SELECT COUNT(*) AS n FROM audit WHERE action='void_pin_fail' AND staff=? AND t>?").bind(staff.name, now - 10 * 60000).first()).n;
          if (recent >= 5) bad('PIN 錯誤太多次,請 10 分鐘後再試', 429);
          const mgrs = (await DB.prepare("SELECT id,name,salt,pin_hash FROM staff WHERE role='manager' AND active=1").all()).results;
          approver = null;
          for (const m of mgrs) if (safeEq(await hashPin(body.pin, m.salt), m.pin_hash)) { approver = m; break; }
          if (!approver) { await audit(DB, staff.name, 'void_pin_fail', ''); bad('店長 PIN 唔啱', 403); }
        }
        const row = await DB.prepare('SELECT data FROM orders WHERE id=?').bind(id).first();
        if (!row) bad('搵唔到訂單', 404);
        const o = JSON.parse(row.data);
        if (o.void) bad('呢張單已經作廢');
        const patch = { void: true, vt: now, vr: body.reason, vs: !!body.restock, voidBy: staff.name, approvedBy: approver.name };
        await DB.prepare('UPDATE orders SET data=json_patch(data,?),u=? WHERE id=?').bind(JSON.stringify(patch), now, id).run();
        await audit(DB, staff.name, 'void', `#${o.no} $${o.total} ${body.reason}${body.restock ? ' 退庫存' : ''} 批准:${approver.name}`);
        return json(patch);
      }
    }

    // Manager QR security controls and recent security events.
    if (seg[0] === 'qr-security') {
      need(staff, 'manager');
      await DB.prepare(`CREATE TABLE IF NOT EXISTS qr_security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, token_hash TEXT NOT NULL, table_name TEXT NOT NULL,
        created_at INTEGER NOT NULL, status TEXT NOT NULL, detail TEXT DEFAULT '',
        request_id TEXT UNIQUE, fingerprint TEXT, order_id INTEGER
      )`).run();
      if (method === 'GET') {
        const settings = await loadQrSecurity(DB);
        const events = (await DB.prepare("SELECT id,table_name,created_at,status,detail FROM qr_security_events WHERE status!='accepted' ORDER BY id DESC LIMIT 30").all()).results;
        return json({ settings, events });
      }
      if (method === 'PATCH') {
        const cur = await loadQrSecurity(DB);
        const num = (v, lo, hi, d) => { const n = Number(v); return v != null && v !== '' && Number.isFinite(n) ? Math.min(hi, Math.max(lo, Math.round(n))) : d; };
        const flag = (v, d) => (v === undefined ? d : !!v);
        const settings = {
          paused: flag(body.paused, cur.paused), confirm: flag(body.confirm, cur.confirm), requireOpen: flag(body.requireOpen, cur.requireOpen),
          maxQty: num(body.maxQty, 1, 200, cur.maxQty), maxTotal: num(body.maxTotal, 50, 100000, cur.maxTotal),
          maxPendingTable: num(body.maxPendingTable, 1, 20, cur.maxPendingTable), maxPendingAll: num(body.maxPendingAll, 1, 200, cur.maxPendingAll),
          openHours: num(body.openHours, 1, 24, cur.openHours),
        };
        await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_security',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
          .bind(JSON.stringify(settings), now, staff.name).run();
        await audit(DB, staff.name, 'qr_security_pause', (settings.paused ? '全店暫停 QR 點餐' : '全店 QR 點餐運作中') + ` · 需確認:${settings.confirm ? '是' : '否'} 需開枱:${settings.requireOpen ? '是' : '否'} 上限:${settings.maxQty}件/$${settings.maxTotal}`);
        return json({ settings });
      }
    }

    // Cashier: see which tables are open and open/close them (no tokens are exposed to cashiers)
    if (seg[0] === 'qr-tables' && seg[1] === 'open' && method === 'POST') {
      need(staff, 'manager', 'cashier');
      const security = await loadQrSecurity(DB);
      const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_tables'").first();
      const tables = row ? JSON.parse(row.v) : [];
      const target = tables.find((x) => x.table === String(body.table || ''));
      if (!target) bad('搵唔到枱號', 404);
      if (!target.active) bad('呢張枱嘅 QR 已停用', 409);
      if (body.open) target.openUntil = now + security.openHours * 3600e3; else delete target.openUntil;
      await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_tables',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
        .bind(JSON.stringify(tables), now, staff.name).run();
      const tst = await getKv(DB, 'table_state', {});
      tst[target.table] = { ...(tst[target.table] || {}) };
      if (body.open) tst[target.table].openUntil = target.openUntil; else delete tst[target.table].openUntil;
      await putKv(DB, 'table_state', tst, staff.name, now);
      await audit(DB, staff.name, 'qr_table_open', `枱${target.table} ${body.open ? '開枱' : '收枱'}`);
      return json({ table: target.table, open: !!body.open, openUntil: target.openUntil || null });
    }
    if (seg[0] === 'qr-tables' && !seg[1] && method === 'GET' && staff.role === 'cashier') {
      const security = await loadQrSecurity(DB);
      const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_tables'").first();
      const tables = (row ? JSON.parse(row.v) : []).map((x) => ({ table: x.table, active: x.active, openUntil: x.openUntil || null }));
      return json({ tables, requireOpen: security.requireOpen, confirm: security.confirm });
    }

    // QR table management
    if (seg[0] === 'qr-tables') {
      need(staff, 'manager');
      const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_tables'").first();
      const tables = row ? JSON.parse(row.v) : [];
      if (!seg[1] && method === 'GET') return json({ tables });
      if (!seg[1] && method === 'POST') {
        const table = String(body.table || '').trim().slice(0,12);
        if (!/^[\p{L}\p{N}-]{1,12}$/u.test(table)) bad('枱號只可使用中英文、數字或連字號（最多 12 字）');
        if (tables.length >= 100) bad('最多可建立 100 張枱號 QR Code');
        if (tables.some((x) => x.table === table)) bad('呢個枱號已經有 QR Code');
        const token = b64u(crypto.getRandomValues(new Uint8Array(24)).buffer);
        tables.push({ table, token, active: true, createdAt: now });
        await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_tables',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
          .bind(JSON.stringify(tables), now, staff.name).run();
        await audit(DB, staff.name, 'qr_table_add', table);
        await ensureTables(DB, staff.name, now);
        const tbl = await getKv(DB, 'tables', { list: [] });
        if (!tbl.list.includes(table)) { tbl.list.push(table); tbl.list.sort(natSort); await putKv(DB, 'tables', tbl, staff.name, now); }
        return json({ table, token, active: true });
      }
      if (seg[1] && method === 'PATCH') {
        const target = tables.find((x) => x.token === seg[1]);
        if (!target) bad('搵唔到 QR Code',404);
        target.active = !!body.active;
        await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_tables',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
          .bind(JSON.stringify(tables), now, staff.name).run();
        await audit(DB, staff.name, 'qr_table_edit', target.table + (target.active?' 啟用':' 停用'));
        return json({ table: target.table, active: target.active });
      }
      if (seg[1] && method === 'DELETE') {
        const index = tables.findIndex((x) => x.token === seg[1]);
        if (index < 0) bad('搵唔到 QR Code',404);
        const [removed] = tables.splice(index, 1);
        await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_tables',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
          .bind(JSON.stringify(tables), now, staff.name).run();
        await audit(DB, staff.name, 'qr_table_remove', removed.table + ' 移除 QR');
        return json({ ok: true, table: removed.table });
      }
    }

    // table list management + clearing
    if (seg[0] === 'tables' && method === 'POST') {
      if (seg[1] === 'clear') {
        need(staff, 'manager', 'cashier');
        await ensureTables(DB, staff.name, now);
        const tb = await getKv(DB, 'tables', { list: [] });
        const name = String(body.table || '');
        if (!tb.list.includes(name)) bad('搵唔到枱號', 404);
        const pend = (await DB.prepare("SELECT id,data FROM orders WHERE day>=? AND json_extract(data,'$.table')=? AND json_extract(data,'$.pending')=1 AND COALESCE(json_extract(data,'$.void'),0)=0")
          .bind(hkDay(now - DAY), name).all()).results;
        if (pend.length && !body.rejectPending) return json({ error: `枱${name} 仍有 ${pend.length} 張待確認嘅 QR 訂單`, pendingCount: pend.length }, 409);
        for (const row of pend) {
          const patch = { pending: false, void: true, vt: now, vr: '收枱時自動拒絕', vs: true, voidBy: staff.name, approvedBy: staff.name };
          await DB.prepare("UPDATE orders SET data=json_patch(data,?),u=? WHERE id=? AND json_extract(data,'$.pending')=1").bind(JSON.stringify(patch), now, row.id).run();
        }
        if (pend.length) await audit(DB, staff.name, 'qr_order_reject', `枱${name} 收枱時自動拒絕 ${pend.length} 張待確認訂單`);
        const tst = await getKv(DB, 'table_state', {});
        tst[name] = { clearedAt: now }; // also closes QR ordering for this table
        await putKv(DB, 'table_state', tst, staff.name, now);
        const qrt = await getKv(DB, 'qr_tables', []);
        const q = qrt.find((x) => x.table === name);
        if (q && q.openUntil) { delete q.openUntil; await putKv(DB, 'qr_tables', qrt, staff.name, now); }
        await audit(DB, staff.name, 'table_clear', `枱${name} 收枱`);
        return json({ table: name, clearedAt: now });
      }
      need(staff, 'manager');
      await ensureTables(DB, staff.name, now);
      const tb = await getKv(DB, 'tables', { list: [] });
      if (!seg[1]) { // add (no name given = next number)
        let name = String(body.table || '').trim().slice(0, 12);
        if (!name) {
          const nums = tb.list.filter((x) => /^\d+$/.test(x)).map(Number);
          name = String((nums.length ? Math.max(...nums) : 0) + 1);
        }
        if (!TABLE_RE.test(name) || name === '外賣') bad('枱號只可使用中英文、數字或連字號（最多 12 字），不可用「外賣」');
        if (tb.list.includes(name)) bad('已經有呢個枱號', 409);
        if (tb.list.length >= 100) bad('最多 100 張枱');
        tb.list.push(name); tb.list.sort(natSort);
        await putKv(DB, 'tables', tb, staff.name, now);
        const qrt = await getKv(DB, 'qr_tables', []);
        if (!qrt.some((x) => x.table === name)) {
          qrt.push({ table: name, token: b64u(crypto.getRandomValues(new Uint8Array(24)).buffer), active: true, createdAt: now });
          await putKv(DB, 'qr_tables', qrt, staff.name, now);
        }
        await audit(DB, staff.name, 'table_add', name);
        return json({ table: name, list: tb.list });
      }
      if (seg[1] === 'remove') {
        const name = String(body.table || '');
        if (!tb.list.includes(name)) bad('搵唔到枱號', 404);
        if (await tableBusy(DB, name, now)) bad(`枱${name} 仍有用餐訂單，請先「收枱」再移除`, 409);
        tb.list = tb.list.filter((x) => x !== name);
        await putKv(DB, 'tables', tb, staff.name, now);
        const qrt = (await getKv(DB, 'qr_tables', [])).filter((x) => x.table !== name);
        await putKv(DB, 'qr_tables', qrt, staff.name, now);
        const tst = await getKv(DB, 'table_state', {});
        if (tst[name]) { delete tst[name]; await putKv(DB, 'table_state', tst, staff.name, now); }
        await audit(DB, staff.name, 'table_remove', name);
        return json({ list: tb.list });
      }
      if (seg[1] === 'ensure-qr') {
        const qrt = await getKv(DB, 'qr_tables', []);
        let created = 0;
        for (const name of tb.list) {
          if (qrt.some((x) => x.table === name)) continue;
          qrt.push({ table: name, token: b64u(crypto.getRandomValues(new Uint8Array(24)).buffer), active: true, createdAt: now });
          created++;
        }
        if (created) await putKv(DB, 'qr_tables', qrt, staff.name, now);
        await audit(DB, staff.name, 'table_ensure_qr', `建立 ${created} 個 QR`);
        return json({ created });
      }
    }

    // config documents (menu / stock / cash)
    if (seg[0] === 'cfg' && seg[1] && method === 'PUT') {
      const k = seg[1];
      if (!CFG[k]) bad('未知設定', 404);
      need(staff, ...CFG[k]);
      const ok =
        (k === 'menu' && Array.isArray(body.menu) && Array.isArray(body.cats) && Array.isArray(body.notes)) ||
        (k === 'stock' && Array.isArray(body.stk)) ||
        (k === 'cash' && Array.isArray(body.hist));
      if (!ok) bad('資料格式唔啱');
      if (k === 'cash' && body.hist.length > 400) body.hist = body.hist.slice(0, 400);
      const text = JSON.stringify(body);
      if (text.length > 900000) bad('資料太大', 413);
      await DB.prepare('INSERT INTO kv(k,v,u,who) VALUES(?,?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who').bind(k, text, now, staff.name).run();
      if (k !== 'cash') await audit(DB, staff.name, 'cfg_' + k, '更新');
      return json({ ok: true });
    }

    // ----- manager only -----
    if (seg[0] === 'staff') {
      need(staff, 'manager');
      if (!seg[1] && method === 'GET')
        return json({ staff: (await DB.prepare('SELECT id,name,role,active,created_at FROM staff ORDER BY active DESC,role,name').all()).results });
      if (!seg[1] && method === 'POST') {
        if (!validName(body.name) || !validPin(body.pin) || !ROLES.includes(body.role)) bad('名稱 1–20 字、PIN 4–8 位數字、角色要揀');
        const salt = newSalt();
        try {
          await DB.prepare('INSERT INTO staff(name,role,pin_hash,salt,created_at) VALUES(?,?,?,?,?)')
            .bind(body.name.trim(), body.role, await hashPin(body.pin, salt), salt, now).run();
        } catch { bad('已經有同名員工', 409); }
        await audit(DB, staff.name, 'staff_add', `${body.name.trim()} (${body.role})`);
        return json({ ok: true });
      }
      const id = Number(seg[1]);
      if (id && method === 'PATCH') {
        const t = await DB.prepare('SELECT * FROM staff WHERE id=?').bind(id).first();
        if (!t) bad('搵唔到員工', 404);
        const newRole = body.role ?? t.role, newActive = body.active ?? !!t.active;
        if (!ROLES.includes(newRole)) bad('角色唔啱');
        if (id === staff.id && (newRole !== 'manager' || !newActive)) bad('唔可以降低或停用自己');
        if (t.role === 'manager' && t.active && (newRole !== 'manager' || !newActive)) {
          const others = (await DB.prepare("SELECT COUNT(*) AS n FROM staff WHERE role='manager' AND active=1 AND id<>?").bind(id).first()).n;
          if (!others) bad('至少要保留一個店長');
        }
        const name = body.name != null ? body.name : t.name;
        if (!validName(name)) bad('名稱唔啱');
        let salt = t.salt, hash = t.pin_hash;
        if (body.pin != null) {
          if (!validPin(body.pin)) bad('PIN 要 4–8 位數字');
          salt = newSalt(); hash = await hashPin(body.pin, salt);
        }
        try {
          await DB.prepare('UPDATE staff SET name=?,role=?,active=?,pin_hash=?,salt=?,fails=0,locked_until=0 WHERE id=?')
            .bind(name.trim(), newRole, newActive ? 1 : 0, hash, salt, id).run();
        } catch { bad('已經有同名員工', 409); }
        await audit(DB, staff.name, 'staff_edit', `${t.name}${body.pin != null ? ' 重設PIN' : ''}${body.role ? ' 角色→' + newRole : ''}${body.active != null ? (newActive ? ' 啟用' : ' 停用') : ''}`);
        return json({ ok: true });
      }
    }
    if (seg[0] === 'audit' && method === 'GET') {
      need(staff, 'manager');
      return json({ audit: (await DB.prepare('SELECT t,staff,action,detail FROM audit ORDER BY id DESC LIMIT 100').all()).results });
    }
    if (seg[0] === 'backups') {
      need(staff, 'manager');
      if (!seg[1] && method === 'GET')
        return json({ backups: (await DB.prepare('SELECT day,t FROM backups ORDER BY day DESC').all()).results });
      if (seg[1] === 'restore' && method === 'POST') {
        const b = await DB.prepare('SELECT data FROM backups WHERE day=?').bind(String(body.day)).first();
        if (!b) bad('搵唔到備份', 404);
        const snap = JSON.parse(b.data);
        for (const k of Object.keys(snap)) {
          if (!CFG[k]) continue;
          await DB.prepare('INSERT INTO kv(k,v,u,who) VALUES(?,?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who')
            .bind(k, JSON.stringify(snap[k]), now, staff.name).run();
        }
        await audit(DB, staff.name, 'restore', body.day);
        return json({ ok: true });
      }
    }
    if (seg[0] === 'backup.json' && method === 'GET') {
      need(staff, 'manager');
      const kv = (await DB.prepare('SELECT k,v FROM kv').all()).results;
      const cfg = {}; kv.forEach((r) => { cfg[r.k] = JSON.parse(r.v); });
      const orders = (await DB.prepare('SELECT id,t,data FROM orders ORDER BY t').all()).results.map(rowToOrder);
      return json({ v: 2, exportedAt: now, cfg, orders });
    }

    bad('搵唔到呢個 API', 404);
  } catch (e) {
    if (e instanceof HttpError) return json({ error: e.message }, e.status);
    const ref = Math.random().toString(36).slice(2, 8).toUpperCase();
    let path = '?';
    try { path = new URL(request.url).pathname; } catch { /* ignore */ }
    console.error('[server_error]', ref, request.method, path, e && (e.stack || e.message || e));
    try { // best effort: visible in the 員工 > 操作紀錄 list and in D1 (table audit)
      await env.DB.prepare('INSERT INTO audit(t,staff,action,detail) VALUES(?,?,?,?)')
        .bind(Date.now(), '系統', 'server_error', `${ref} ${request.method} ${path} :: ${String((e && (e.name + ': ' + e.message)) || e).slice(0, 300)}`).run();
    } catch { /* the database itself may be the problem */ }
    return json({ error: `伺服器錯誤（代碼 ${ref}）`, ref }, 500);
  }
}
