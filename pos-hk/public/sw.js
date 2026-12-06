// HK POS service worker: lets the POS open without a network. API calls are NEVER cached.
const V = 'hkpos-shell-v1';
const SHELL = ['/', '/qrcode.min.js', '/manifest.webmanifest', '/icon-192.png', '/icon-512.png'];

self.addEventListener('install', (e) => {
  e.waitUntil(caches.open(V).then((c) => Promise.all(SHELL.map((u) => c.add(u).catch(() => {})))).then(() => self.skipWaiting()));
});
self.addEventListener('activate', (e) => {
  e.waitUntil(caches.keys().then((ks) => Promise.all(ks.filter((k) => k !== V && k.startsWith('hkpos-')).map((k) => caches.delete(k)))).then(() => self.clients.claim()));
});

async function networkFirst(req, key) {
  const cache = await caches.open(V);
  const net = fetch(req).then((r) => { if (r && r.ok) cache.put(key, r.clone()); return r; });
  const cached = await cache.match(key);
  try {
    // prefer fresh code, but do not make the cashier wait on a dead connection
    return await Promise.race([net, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), cached ? 3500 : 15000))]);
  } catch (e) {
    net.catch(() => {});
    if (cached) return cached;
    throw e;
  }
}
async function cacheFirst(req) {
  const cache = await caches.open(V);
  const hit = await cache.match(req);
  if (hit) return hit;
  const r = await fetch(req);
  if (r && r.ok) cache.put(req, r.clone());
  return r;
}
async function staleWhileRevalidate(req) {
  const cache = await caches.open(V);
  const hit = await cache.match(req);
  const net = fetch(req).then((r) => { if (r && r.ok) cache.put(req, r.clone()); return r; }).catch(() => hit);
  return hit || net;
}

self.addEventListener('fetch', (e) => {
  const req = e.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;
  const p = url.pathname;
  if (p.startsWith('/api/public/images/')) { e.respondWith(cacheFirst(req)); return; }
  if (p.startsWith('/api/')) return;            // data always comes live from the server
  if (p === '/order.html') return;              // customer QR page is never served from cache
  if (p === '/' || p === '/index.html') { e.respondWith(networkFirst(req, '/')); return; }
  if (SHELL.includes(p)) e.respondWith(staleWhileRevalidate(req));
});
