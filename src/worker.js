import { DurableObject } from 'cloudflare:workers';

// Сервер хранит только зашифрованную игру (ключ знает лишь тот, кто знает PIN)
// и хэш токена доступа. Сам PIN на сервер не попадает.

const CORS = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'GET,POST,PUT,OPTIONS',
  'access-control-allow-headers': 'content-type,x-auth',
};
const json = (o, s = 200) => new Response(JSON.stringify(o), { status: s, headers: { ...CORS, 'content-type': 'application/json' } });
const ID_RE = /^[A-Z0-9]{6}$/;
const TOKEN_RE = /^[0-9a-f]{64}$/;
const MAX_DATA = 300_000;
const MAX_FAILS = 8;
const LOCK_MS = 15 * 60 * 1000;
const EXPIRE_MS = 30 * 24 * 60 * 60 * 1000;

async function sha(t) {
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(t));
  return [...new Uint8Array(d)].map(b => b.toString(16).padStart(2, '0')).join('');
}

export class GameStore extends DurableObject {
  async fetch(req) {
    const st = this.ctx.storage;
    let rec = await st.get('rec');
    const touch = () => st.setAlarm(Date.now() + EXPIRE_MS);

    if (req.method === 'POST') {
      if (rec) return json({ error: 'exists' }, 409);
      const b = await req.json().catch(() => ({}));
      if (!TOKEN_RE.test(b.token || '') || typeof b.data !== 'string' || b.data.length > MAX_DATA) return json({ error: 'bad' }, 400);
      rec = { auth: await sha(b.token), data: b.data, v: 1, fails: 0, lock: 0 };
      await st.put('rec', rec); await touch();
      return json({ v: 1 });
    }

    if (!rec) return json({ error: 'notfound' }, 404);
    if (rec.lock > Date.now()) return json({ error: 'locked', until: rec.lock }, 429);

    const tok = req.headers.get('x-auth') || '';
    if (!TOKEN_RE.test(tok) || (await sha(tok)) !== rec.auth) {
      rec.fails = (rec.fails || 0) + 1;
      if (rec.fails >= MAX_FAILS) { rec.lock = Date.now() + LOCK_MS; rec.fails = 0; }
      await st.put('rec', rec);
      return json({ error: 'auth', left: MAX_FAILS - rec.fails }, 401);
    }
    if (rec.fails) { rec.fails = 0; await st.put('rec', rec); }

    if (req.method === 'GET') return json({ data: rec.data, v: rec.v });

    if (req.method === 'PUT') {
      const b = await req.json().catch(() => ({}));
      if (typeof b.data !== 'string' || b.data.length > MAX_DATA) return json({ error: 'bad' }, 400);
      rec.data = b.data; rec.v++;
      await st.put('rec', rec); await touch();
      return json({ v: rec.v });
    }
    return json({ error: 'method' }, 405);
  }

  async alarm() { await this.ctx.storage.deleteAll(); }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    if (req.method === 'OPTIONS') return new Response(null, { headers: CORS });

    let id = null;
    if (url.pathname === '/api/game' && req.method === 'POST') {
      const body = await req.text();
      try { id = JSON.parse(body).id; } catch { return json({ error: 'bad' }, 400); }
      if (!ID_RE.test(id || '')) return json({ error: 'bad' }, 400);
      return env.GAME.get(env.GAME.idFromName(id)).fetch(new Request(req.url, { method: 'POST', body }));
    }
    const m = url.pathname.match(/^\/api\/game\/([A-Z0-9]{6})$/);
    if (!m) return json({ error: 'notfound' }, 404);
    return env.GAME.get(env.GAME.idFromName(m[1])).fetch(req);
  },
};
