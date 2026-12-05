// Cloudflare Pages Function — all /api/* routes.
// Bindings needed: DB (D1) and SESSION_SECRET (secret/environment variable).

const ROLES = ['manager', 'cashier', 'kitchen'];
const PAYS = ['現金', '八達通', 'FPS', 'PayMe', '支付寶HK', '微信支付HK', '信用卡', '待付款'];
const SETTLE_PAYS = PAYS.filter((p) => p !== '待付款');
const REASONS = ['客人取消', '落錯單', '食物有問題', '其他'];
const CFG = { menu: ['manager'], stock: ['manager'], cash: ['manager', 'cashier'] };
const CFG_READ = { manager: ['menu', 'stock', 'cash'], cashier: ['menu', 'stock', 'cash'], kitchen: [] };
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
async function makeToken(env,staff,branchId=staff.branch_id){
  const payload=b64u(enc.encode(JSON.stringify({sid:staff.id,v:staff.salt.slice(0,8),bid:branchId,exp:Math.floor(Date.now()/1000)+SESSION_SECONDS})));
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
  const s=await env.DB.prepare('SELECT id,name,role,salt,org_id,branch_id,is_owner FROM staff WHERE id=? AND active=1').bind(p.sid).first();
  if(!s||s.salt.slice(0,8)!==p.v)return null;
  const bid=s.is_owner?(Number(p.bid)||s.branch_id):s.branch_id;
  const b=await env.DB.prepare('SELECT b.id,b.org_id,b.name,b.code,o.name AS org_name,o.brand_name FROM branches b JOIN organizations o ON o.id=b.org_id WHERE b.id=? AND b.active=1 AND o.active=1').bind(bid).first();
  if(!b||(!s.is_owner&&b.org_id!==s.org_id))return null;
  return {...s,active_org_id:b.org_id,active_branch_id:b.id,branch_name:b.name,org_name:b.org_name,brand_name:b.brand_name};
}
const me=s=>({id:s.id,name:s.name,role:s.role,isOwner:!!s.is_owner,orgId:s.active_org_id,branchId:s.active_branch_id,orgName:s.org_name,brandName:s.brand_name,branchName:s.branch_name});
const audit=(db,who,action,detail,orgId=1,branchId=1)=>db.prepare('INSERT INTO audit(t,staff,action,detail,org_id,branch_id) VALUES(?,?,?,?,?,?)').bind(Date.now(),who,action,detail||'',orgId,branchId).run();
const tenantGet=(db,branchId,key)=>db.prepare('SELECT v FROM tenant_kv WHERE branch_id=? AND k=?').bind(branchId,key).first();
const tenantPut=(db,orgId,branchId,key,value,now,who)=>db.prepare('INSERT INTO tenant_kv(org_id,branch_id,k,v,u,who) VALUES(?,?,?,?,?,?) ON CONFLICT(branch_id,k) DO UPDATE SET org_id=excluded.org_id,v=excluded.v,u=excluded.u,who=excluded.who').bind(orgId,branchId,key,JSON.stringify(value),now,who).run();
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

const stripForKitchen = (o) => ({
  id: o.id, no: o.no, t: o.t, table: o.table, done: !!o.done, void: !!o.void,
  items: o.items.map((i) => ({ n: i.n, q: i.q, notes: i.notes || [], ch: (i.ch || []).map((c) => ({ n: c.n })) })),
});
const rowToOrder = (r) => ({ id: r.id, t: r.t, ...JSON.parse(r.data) });

async function ensureBackup(env,now,orgId,branchId){const day=hkDay(now);const have=await env.DB.prepare('SELECT 1 AS x FROM tenant_backups WHERE branch_id=? AND day=?').bind(branchId,day).first();if(have)return;const rows=(await env.DB.prepare('SELECT k,v FROM tenant_kv WHERE branch_id=?').bind(branchId).all()).results;const snap={};rows.forEach(r=>snap[r.k]=JSON.parse(r.v));await env.DB.prepare('INSERT OR IGNORE INTO tenant_backups(branch_id,day,data,t) VALUES(?,?,?,?)').bind(branchId,day,JSON.stringify(snap),now).run();await env.DB.prepare('DELETE FROM tenant_backups WHERE branch_id=? AND day NOT IN (SELECT day FROM tenant_backups WHERE branch_id=? ORDER BY day DESC LIMIT 30)').bind(branchId,branchId).run();}

// ---------- main handler ----------
export async function onRequest(ctx) {
  const { request, env } = ctx;
  try {
    if (!env.DB) bad('伺服器未設定 D1 資料庫(DB)', 500);
    if (!env.SESSION_SECRET || env.SESSION_SECRET.length < 16) bad('伺服器未設定 SESSION_SECRET(至少 16 字元)', 500);
    const url = new URL(request.url);
    const method = request.method;
    if (method !== 'GET') {
      const o = request.headers.get('origin');
      if (o && new URL(o).host !== url.host) bad('Origin 唔啱', 403);
    }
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
      const r=await DB.prepare('INSERT INTO staff(name,role,pin_hash,salt,created_at,org_id,branch_id,is_owner) VALUES(?,?,?,?,?,1,1,1) RETURNING id,name,role,salt,org_id,branch_id,is_owner').bind(body.name.trim(),'manager',await hashPin(body.pin,salt),salt,now).first();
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
      return json({ me: me(s) }, 200, { 'set-cookie': cookieHeader(await makeToken(env,s,s.branch_id),SESSION_SECONDS) });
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
      const table=await DB.prepare('SELECT id,org_id,branch_id,table_name AS table,token,active FROM qr_tables WHERE token=? AND active=1').bind(token).first();
      if(!table)bad('QR Code 無效或已停用',404);
      const securityRow=await tenantGet(DB,table.branch_id,'qr_security');
      const security = securityRow ? JSON.parse(securityRow.v) : { paused: false };
      if (security.paused) bad('餐廳暫停 QR 自助點餐，請通知店員', 503);
      const menuRow=await tenantGet(DB,table.branch_id,'menu');
      if (!menuRow) bad('餐牌尚未設定', 503);
      const cfg = JSON.parse(menuRow.v);
      const menu = (cfg.menu || []).map((m) => { const { rec, ...item } = m; return { ...item, opts: (m.opts || []).map((g) => ({ ...g, ch: (g.ch || []).map((c) => { const { rec, ...choice } = c; return choice; }) })) }; });
      return json({ table: table.table, menu, cats: cfg.cats || [], notes: cfg.notes || [], serviceRate: 10 });
    }
    if (seg[0] === 'public' && seg[1] === 'orders' && method === 'POST') {
      const token = String(body.token || '');
      const table=await DB.prepare('SELECT id,org_id,branch_id,table_name AS table,token,active FROM qr_tables WHERE token=? AND active=1').bind(token).first();
      if(!table)bad('QR Code 無效或已停用',404);
      const securityRow=await tenantGet(DB,table.branch_id,'qr_security');
      const security = securityRow ? JSON.parse(securityRow.v) : { paused: false };
      if (security.paused) bad('餐廳暫停 QR 自助點餐，請通知店員', 503);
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
      // QR abuse protection: stable request IDs, per-table throttling and duplicate-basket warning.
      await DB.prepare(`CREATE TABLE IF NOT EXISTS tenant_qr_security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, org_id INTEGER NOT NULL, branch_id INTEGER NOT NULL, token_hash TEXT NOT NULL, table_name TEXT NOT NULL,
        created_at INTEGER NOT NULL, status TEXT NOT NULL, detail TEXT DEFAULT '',
        request_id TEXT UNIQUE, fingerprint TEXT, order_id INTEGER
      )`).run();
      const requestId = String(body.requestId || crypto.randomUUID());
      if (!/^[a-f0-9-]{36}$/i.test(requestId)) bad('訂單識別碼不正確');
      const tokenHash = hex(await crypto.subtle.digest('SHA-256', enc.encode(token)));
      const prior = await DB.prepare('SELECT order_id FROM tenant_qr_security_events WHERE request_id=? AND token_hash=? AND branch_id=?').bind(requestId,tokenHash,table.branch_id).first();
      if (prior && prior.order_id) {
        const existing = await DB.prepare('SELECT id,t,data FROM orders WHERE id=? AND branch_id=?').bind(prior.order_id,table.branch_id).first();
        if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
      }
      if (prior) bad('訂單正在處理，請勿重複提交；如未見訂單，請通知店員', 409);
      const fingerprint = JSON.stringify(items.map((i) => ({ id: i.id, q: i.q, choices: i.ch.map((x) => x.n), notes: i.notes })).sort((a,b) => a.id-b.id));
      const duplicate = await DB.prepare("SELECT id FROM tenant_qr_security_events WHERE token_hash=? AND fingerprint=? AND branch_id=? AND status='accepted' AND created_at>? ORDER BY id DESC LIMIT 1")
        .bind(tokenHash,fingerprint,table.branch_id,now-30000).first();
      if (duplicate && !body.confirmDuplicate) {
        await DB.prepare("INSERT INTO tenant_qr_security_events(org_id,branch_id,token_hash,table_name,created_at,status,detail,fingerprint) VALUES(?,?,?,?,?,'duplicate_warning','30秒內出現相同餐點組合',?)").bind(table.org_id,table.branch_id,tokenHash,table.table,now,fingerprint).run();
        await audit(DB,'QR安全防護','qr_duplicate_warning',`枱${table.table} 30秒內相同餐點組合`,table.org_id,table.branch_id);
        bad('偵測到這張枱在 30 秒內已送出相同餐點。若確定是另一張新訂單，請再次確認。', 409);
      }
      const counts = await DB.prepare("SELECT SUM(CASE WHEN created_at>? THEN 1 ELSE 0 END) AS minute_count, COUNT(*) AS ten_minute_count FROM tenant_qr_security_events WHERE token_hash=? AND branch_id=? AND status='accepted' AND created_at>?")
        .bind(now-60000,tokenHash,table.branch_id,now-600000).first();
      if (Number(counts?.minute_count || 0) >= 5 || Number(counts?.ten_minute_count || 0) >= 20) {
        await DB.prepare("INSERT INTO tenant_qr_security_events(org_id,branch_id,token_hash,table_name,created_at,status,detail) VALUES(?,?, ?,?,?,'rate_limited','超出餐枱下單頻率限制')").bind(table.org_id,table.branch_id,tokenHash,table.table,now).run();
        await audit(DB,'QR安全防護','qr_rate_limited',`枱${table.table} 下單頻率超出限制`,table.org_id,table.branch_id);
        bad('這張枱下單太頻密，請稍等一會或通知店員。', 429);
      }
      const claim = await DB.prepare("INSERT OR IGNORE INTO tenant_qr_security_events(org_id,branch_id,token_hash,table_name,created_at,status,detail,request_id,fingerprint) VALUES(?,?, ?,?,?,'processing','訂單處理中',?,?)").bind(table.org_id,table.branch_id,tokenHash,table.table,now,requestId,fingerprint).run();
      if (!claim.meta?.changes) {
        const existingClaim = await DB.prepare('SELECT order_id FROM tenant_qr_security_events WHERE request_id=? AND token_hash=? AND branch_id=?').bind(requestId,tokenHash,table.branch_id).first();
        if (existingClaim?.order_id) {
          const existing = await DB.prepare('SELECT id,t,data FROM orders WHERE id=? AND branch_id=?').bind(existingClaim.order_id,table.branch_id).first();
          if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
        }
        bad('訂單正在處理，請勿重複提交；如未見訂單，請通知店員', 409);
      }
      const order=cleanOrder({table:table.table,items,svc:true,pay:'待付款',dd},{name:'QR客人',id:0});
      order.source='QR';
      const day=hkDay(now);
      const n=(await DB.prepare('INSERT INTO branch_counters(org_id,branch_id,day,n) VALUES(?,?,?,1) ON CONFLICT(branch_id,day) DO UPDATE SET n=n+1 RETURNING n').bind(table.org_id,table.branch_id,day).first()).n;
      order.no=String(n).padStart(3,'0');
      const r=await DB.prepare('INSERT INTO orders(day,t,u,data,org_id,branch_id) VALUES(?,?,?,?,?,?) RETURNING id').bind(day,now,now,JSON.stringify(order),table.org_id,table.branch_id).first();
      await DB.prepare("UPDATE tenant_qr_security_events SET status='accepted',detail=?,order_id=? WHERE request_id=? AND branch_id=?").bind(`訂單 #${order.no}`,r.id,requestId,table.branch_id).run();
      await DB.prepare('DELETE FROM tenant_qr_security_events WHERE branch_id=? AND created_at<?').bind(table.branch_id,now-DAY).run();
      await audit(DB,'QR客人','qr_order',`#${order.no} 枱${table.table}`,table.org_id,table.branch_id);
      return json({id:r.id,t:now,...order},201);
    }

    // ----- everything below needs a session -----
    const staff=await currentStaff(request,env);
    if(!staff)bad('請先登入',401);
    const orgId=staff.active_org_id,branchId=staff.active_branch_id;
    const branchAudit=(who,action,detail)=>audit(DB,who,action,detail,orgId,branchId);

    // Head office branch selector and consolidated administration.
    if(seg[0]==='context'&&method==='GET'){
      const branches=staff.is_owner?(await DB.prepare('SELECT b.id AS branchId,b.org_id AS orgId,b.name AS branchName,b.code,o.name AS orgName,o.brand_name AS brandName FROM branches b JOIN organizations o ON o.id=b.org_id WHERE b.active=1 AND o.active=1 ORDER BY o.name,b.name').all()).results:(await DB.prepare('SELECT b.id AS branchId,b.org_id AS orgId,b.name AS branchName,b.code,o.name AS orgName,o.brand_name AS brandName FROM branches b JOIN organizations o ON o.id=b.org_id WHERE b.id=?').bind(branchId).all()).results;
      return json({branches,currentBranchId:branchId,isOwner:!!staff.is_owner});
    }
    if(seg[0]==='context'&&method==='POST'){
      if(!staff.is_owner)bad('只有總公司帳戶可以切換分店',403);
      const bid=Number(body.branchId),target=await DB.prepare('SELECT id FROM branches WHERE id=? AND active=1').bind(bid).first();if(!target)bad('分店不存在或已停用',404);
      return json({ok:true,me:me({...staff,active_branch_id:bid,active_org_id:(await DB.prepare('SELECT org_id FROM branches WHERE id=?').bind(bid).first()).org_id,branch_name:(await DB.prepare('SELECT name FROM branches WHERE id=?').bind(bid).first()).name})},200,{'set-cookie':cookieHeader(await makeToken(env,staff,bid),SESSION_SECONDS)});
    }
    if(seg[0]==='hq'&&staff.is_owner){
      if(seg[1]==='organizations'&&method==='GET')return json({organizations:(await DB.prepare('SELECT id,name,brand_name,active,created_at FROM organizations ORDER BY id').all()).results});
      if(seg[1]==='organizations'&&method==='POST'){
        const name=String(body.name||'').trim().slice(0,60),brand=String(body.brandName||'').trim().slice(0,60),branchName=String(body.branchName||'總店').trim().slice(0,60),code=String(body.code||'MAIN').trim().toUpperCase().slice(0,12);
        if(!name||!brand||!branchName||!/^[A-Z0-9-]{1,12}$/.test(code))bad('請填寫餐廳名稱、品牌名稱、首間分店及有效代碼');
        const org=await DB.prepare('INSERT INTO organizations(name,brand_name,created_at) VALUES(?,?,?) RETURNING id').bind(name,brand,now).first();
        const br=await DB.prepare('INSERT INTO branches(org_id,name,code,created_at) VALUES(?,?,?,?) RETURNING id').bind(org.id,branchName,code,now).first();
        await audit(DB,staff.name,'hq_org_add',name+' / '+branchName,org.id,br.id);return json({organization:{id:org.id,name,brand_name:brand},branch:{id:br.id,name:branchName,code}});
      }
      if(seg[1]==='branches'&&method==='GET')return json({branches:(await DB.prepare('SELECT b.id,b.org_id,b.name,b.code,b.active,o.name AS org_name,o.brand_name FROM branches b JOIN organizations o ON o.id=b.org_id ORDER BY o.name,b.name').all()).results});
      if(seg[1]==='branches'&&method==='POST'){
        const org=await DB.prepare('SELECT id FROM organizations WHERE id=? AND active=1').bind(Number(body.orgId)).first(),name=String(body.name||'').trim().slice(0,60),code=String(body.code||'').trim().toUpperCase().slice(0,12);
        if(!org||!name||!/^[A-Z0-9-]{1,12}$/.test(code))bad('分店資料不正確');
        const br=await DB.prepare('INSERT INTO branches(org_id,name,code,created_at) VALUES(?,?,?,?) RETURNING id').bind(org.id,name,code,now).first();await audit(DB,staff.name,'hq_branch_add',name,org.id,br.id);return json({id:br.id,orgId:org.id,name,code});
      }
      if(seg[1]==='branches'&&seg[2]&&method==='PATCH'){
        const b=await DB.prepare('SELECT id,org_id FROM branches WHERE id=?').bind(Number(seg[2])).first();if(!b)bad('搵唔到分店',404);
        await DB.prepare('UPDATE branches SET active=? WHERE id=?').bind(body.active?1:0,b.id).run();await audit(DB,staff.name,'hq_branch_status','分店 '+b.id+(body.active?' 啟用':' 停用'),b.org_id,b.id);return json({ok:true});
      }
      if(seg[1]==='report'&&method==='GET'){
        const from=String(url.searchParams.get('from')||''),to=String(url.searchParams.get('to')||'');if(!/^\\d{4}-\\d{2}-\\d{2}$/.test(from)||!/^\\d{4}-\\d{2}-\\d{2}$/.test(to))bad('日期格式唔啱');
        const rows=(await DB.prepare('SELECT o.branch_id,o.org_id,o.data,b.name AS branch_name,org.name AS org_name,org.brand_name FROM orders o JOIN branches b ON b.id=o.branch_id JOIN organizations org ON org.id=o.org_id WHERE o.day>=? AND o.day<=? ORDER BY o.t DESC LIMIT 30000').bind(from,to).all()).results;
        const map=new Map();for(const row of rows){let x=map.get(row.branch_id);if(!x){x={branchId:row.branch_id,orgId:row.org_id,restaurant:row.org_name,brand:row.brand_name,branch:row.branch_name,paidOrders:0,revenue:0,unpaidOrders:0,unpaidAmount:0,voidOrders:0};map.set(row.branch_id,x)}const o=JSON.parse(row.data);if(o.void){x.voidOrders++;continue}if(o.pay==='待付款'){x.unpaidOrders++;x.unpaidAmount+=Number(o.total)||0}else{x.paidOrders++;x.revenue+=Number(o.total)||0}}
        const list=[...map.values()].map(x=>({...x,revenue:Math.round(x.revenue*100)/100,unpaidAmount:Math.round(x.unpaidAmount*100)/100}));const totals=list.reduce((a,x)=>({paidOrders:a.paidOrders+x.paidOrders,revenue:Math.round((a.revenue+x.revenue)*100)/100,unpaidOrders:a.unpaidOrders+x.unpaidOrders,unpaidAmount:Math.round((a.unpaidAmount+x.unpaidAmount)*100)/100,voidOrders:a.voidOrders+x.voidOrders}),{paidOrders:0,revenue:0,unpaidOrders:0,unpaidAmount:0,voidOrders:0});return json({branches:list,totals});
      }
    }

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
      await branchAudit(staff.name,'menu_image_upload',key);
      return json({ ok: true, url: '/api/public/images/' + key });
    }

    // sync (polling)
    if (seg[0] === 'sync' && method === 'GET') {
      const since = Number(url.searchParams.get('since')) || 0;
      const cfg = {};
      const keys = CFG_READ[staff.role];
      if (keys.length) {
        const rows=(await DB.prepare(`SELECT k,v,u FROM tenant_kv WHERE branch_id=? AND u>? AND k IN (${keys.map(()=>'?').join(',')})`).bind(branchId,since,...keys).all()).results;
        rows.forEach((r) => { cfg[r.k] = JSON.parse(r.v); });
      }
      let rows;
      if (since === 0) {
        let from;
        if (staff.role === 'kitchen') from = hkDay(now - DAY);
        else if (staff.role === 'manager') from = hkDay(now - 62 * DAY);
        else {
          let base = now - 2 * DAY;
          const st=await tenantGet(DB,branchId,'stock');
          if (st) {
            const bts = (JSON.parse(st.v).stk || []).map((x) => x.bt).filter((x) => x > 0);
            if (bts.length) base = Math.min(base, ...bts);
          }
          from = hkDay(Math.max(base, now - 62 * DAY));
        }
        rows=(await DB.prepare('SELECT id,t,data FROM orders WHERE branch_id=? AND day>=? ORDER BY t').bind(branchId,from).all()).results;
      } else {
        rows=(await DB.prepare('SELECT id,t,data FROM orders WHERE branch_id=? AND u>? ORDER BY t LIMIT 2000').bind(branchId,since).all()).results;
      }
      let orders = rows.map(rowToOrder);
      if (staff.role === 'kitchen') orders = orders.map(stripForKitchen);
      ctx.waitUntil(ensureBackup(env,now,orgId,branchId).catch(()=>{}));
      return json({ now, orders, cfg });
    }

    // orders
    if (seg[0] === 'orders') {
      if (!seg[1] && method === 'POST') {
        need(staff, 'manager', 'cashier');
        const o = cleanOrder(body, staff);
        const clientRef = String(body.clientRef || '');
        let orderTime = now;
        if (clientRef) {
          if (!/^[a-f0-9-]{36}$/i.test(clientRef)) bad('離線同步識別碼不正確');
          const requestedTime = Number(body.clientCreatedAt);
          if (!Number.isSafeInteger(requestedTime) || requestedTime > now + 5 * 60000 || requestedTime < now - 30 * DAY) bad('訂單時間不正確');
          orderTime = requestedTime;
          await DB.prepare("CREATE UNIQUE INDEX IF NOT EXISTS idx_orders_client_ref ON orders(json_extract(data,'$.clientRef')) WHERE json_extract(data,'$.clientRef') IS NOT NULL").run();
          const existing=await DB.prepare("SELECT id,t,data FROM orders WHERE json_extract(data,'$.clientRef')=? AND branch_id=?").bind(clientRef,branchId).first();
          if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
          o.clientRef = clientRef;
          o.t = orderTime;
        }
        const day = hkDay(orderTime);
        const n=(await DB.prepare('INSERT INTO branch_counters(org_id,branch_id,day,n) VALUES(?,?,?,1) ON CONFLICT(branch_id,day) DO UPDATE SET n=n+1 RETURNING n').bind(orgId,branchId,day).first()).n;
        o.no = String(n).padStart(3, '0');
        let r;
        try {
          r=await DB.prepare('INSERT INTO orders(day,t,u,data,org_id,branch_id) VALUES(?,?,?,?,?,?) RETURNING id').bind(day,orderTime,now,JSON.stringify(o),orgId,branchId).first();
        } catch (error) {
          if (clientRef) {
            const existing = await DB.prepare("SELECT id,t,data FROM orders WHERE json_extract(data,'$.clientRef')=?").bind(clientRef).first();
            if (existing) return json({ id: existing.id, t: existing.t, ...JSON.parse(existing.data), duplicate: true });
          }
          throw error;
        }
        return json({ id: r.id, t: now, ...o });
      }
      if (!seg[1] && method === 'GET') {
        need(staff, 'manager');
        const f = url.searchParams.get('from'), t = url.searchParams.get('to');
        const re = /^\d{4}-\d\d-\d\d$/;
        if (!re.test(f || '') || !re.test(t || '')) bad('日期格式唔啱');
        const rows=(await DB.prepare('SELECT id,t,data FROM orders WHERE branch_id=? AND day>=? AND day<=? ORDER BY t LIMIT 20000').bind(branchId,f,t).all()).results;
        return json({ orders: rows.map(rowToOrder) });
      }
      const id = Number(seg[1]);
      if (id && seg[2] === 'done' && method === 'POST') {
        const done = !!body.done;
        const r = await DB.prepare("UPDATE orders SET data=json_set(data,'$.done',json(?),'$.doneBy',?),u=? WHERE id=? AND branch_id=? RETURNING id")
          .bind(done?'true':'false',staff.name,now,id,branchId).first();
        if (!r) bad('搵唔到訂單', 404);
        return json({ done });
      }
      if (id && seg[2] === 'pay' && method === 'POST') {
        need(staff, 'manager', 'cashier');
        if (!SETTLE_PAYS.includes(body.pay)) bad('付款方式唔啱');
        const row=await DB.prepare('SELECT data FROM orders WHERE id=? AND branch_id=?').bind(id,branchId).first();
        if (!row) bad('搵唔到訂單',404);
        const order = JSON.parse(row.data);
        if (order.source !== 'QR' || order.pay !== '待付款') bad('呢張單唔需要收款');
        let cash = null;
        if (body.pay === '現金' && body.cash != null && body.cash !== '') {
          cash = Number(body.cash);
          if (!Number.isFinite(cash) || cash < order.total) bad('收款金額不足');
        }
        const paid = await DB.prepare("UPDATE orders SET data=json_set(data,'$.pay',json(?),'$.cash',json(?),'$.paidBy',?),u=? WHERE id=? AND branch_id=? AND json_extract(data,'$.pay')='待付款' RETURNING id")
          .bind(JSON.stringify(body.pay),cash==null?'null':JSON.stringify(cash),staff.name,now,id,branchId).first();
        if (!paid) bad('呢張單已經完成收款，請重新整理訂單',409);
        await audit(DB, staff.name, 'qr_order_paid', `#${order.no} ${body.pay}`);
        return json({ pay: body.pay, cash });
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
        await DB.prepare('UPDATE orders SET data=json_patch(data,?),u=? WHERE id=? AND branch_id=?').bind(JSON.stringify(patch),now,id,branchId).run();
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
        const row = await DB.prepare("SELECT v FROM kv WHERE k='qr_security'").first();
        const settings = row ? JSON.parse(row.v) : { paused: false };
        const events = (await DB.prepare("SELECT id,table_name,created_at,status,detail FROM qr_security_events WHERE status!='accepted' ORDER BY id DESC LIMIT 30").all()).results;
        return json({ settings, events });
      }
      if (method === 'PATCH') {
        const settings = { paused: !!body.paused };
        await DB.prepare("INSERT INTO kv(k,v,u,who) VALUES('qr_security',?,?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v,u=excluded.u,who=excluded.who")
          .bind(JSON.stringify(settings), now, staff.name).run();
        await audit(DB, staff.name, 'qr_security_pause', settings.paused ? '全店暫停 QR 點餐' : '恢復全店 QR 點餐');
        return json({ settings });
      }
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
    console.error(e);
    return json({ error: '伺服器錯誤' }, 500);
  }
}
