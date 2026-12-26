// Small notes app. Data lives in memory, so every restart is a clean slate.
import { createServer } from 'node:http';
import { randomBytes, randomUUID, scryptSync, timingSafeEqual } from 'node:crypto';
import { readFile } from 'node:fs/promises';

const users = new Map();
const sessions = new Map();
const notes = new Map();
const failedLogins = new Map();

const send = (res, status, body, headers = {}) => {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
};

async function readBody(req) {
  let raw = '';
  for await (const chunk of req) raw += chunk;
  try { return raw ? JSON.parse(raw) : {}; } catch { return {}; }
}

function currentUser(req) {
  const sid = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '')?.[1];
  return users.get(sessions.get(sid));
}

function hashPassword(password, salt = randomBytes(16).toString('hex')) {
  return `${salt}:${scryptSync(String(password), salt, 32).toString('hex')}`;
}
function passwordMatches(password, stored) {
  return timingSafeEqual(Buffer.from(hashPassword(password, stored.split(':')[0])), Buffer.from(stored));
}

const publicUser = user => ({ id: user.id, email: user.email, role: user.role, name: user.name });

const server = createServer(async (req, res) => {
  const { pathname } = new URL(req.url, 'http://localhost');
  const body = await readBody(req);
  const user = currentUser(req);
  const route = `${req.method} ${pathname}`;

  if (route === 'GET /') {
    res.writeHead(200, { 'content-type': 'text/html' });
    return res.end(await readFile(new URL('./public/index.html', import.meta.url)));
  }
  if (route === 'GET /app.js') {
    res.writeHead(200, { 'content-type': 'text/javascript' });
    return res.end(await readFile(new URL('./public/app.js', import.meta.url)));
  }

  if (route === 'POST /api/signup') {
    if (!body.email || !body.password) return send(res, 400, { error: 'Email and password required' });
    if ([...users.values()].some(u => u.email === body.email)) return send(res, 409, { error: 'Already registered' });
    const created = { id: randomUUID(), email: body.email, password: hashPassword(body.password), role: 'member', name: '' };
    users.set(created.id, created);
    return send(res, 201, publicUser(created));
  }
  if (route === 'POST /api/login') {
    const recent = (failedLogins.get(body.email) ?? []).filter(at => Date.now() - at < 60_000);
    if (recent.length >= 5) return send(res, 429, { error: 'Too many attempts. Try again in a minute.' });
    const found = [...users.values()].find(u => u.email === body.email && passwordMatches(body.password, u.password));
    if (!found) {
      failedLogins.set(body.email, [...recent, Date.now()]);
      return send(res, 401, { error: 'Wrong email or password' });
    }
    const sid = randomUUID();
    sessions.set(sid, found.id);
    return send(res, 200, publicUser(found), { 'set-cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/` });
  }

  if (!user) return send(res, 401, { error: 'Log in first' });

  if (route === 'GET /api/admin/users') {
    if (user.role !== 'admin') return send(res, 403, { error: 'Admins only' });
    return send(res, 200, [...users.values()].map(publicUser));
  }

  if (route === 'GET /api/me') return send(res, 200, publicUser(user));
  if (route === 'PATCH /api/me') {
    if (typeof body.name === 'string') user.name = body.name;
    return send(res, 200, publicUser(user));
  }
  if (route === 'GET /api/notes') return send(res, 200, [...notes.values()].filter(n => n.ownerId === user.id));
  if (route === 'POST /api/notes') {
    const note = { id: randomUUID(), ownerId: user.id, text: String(body.text ?? '') };
    notes.set(note.id, note);
    return send(res, 201, note);
  }

  const id = /^\/api\/notes\/([^/]+)$/.exec(pathname)?.[1];
  const note = id && notes.get(id);
  if (!note || note.ownerId !== user.id) return send(res, 404, { error: 'Not found' });
  if (req.method === 'GET') return send(res, 200, note);
  if (req.method === 'PATCH') {
    note.text = String(body.text ?? note.text);
    return send(res, 200, note);
  }
  if (req.method === 'DELETE') {
    notes.delete(note.id);
    return send(res, 200, { deleted: true });
  }
  return send(res, 405, { error: 'Method not allowed' });
});

server.listen(Number(process.env.PORT ?? 4310), '127.0.0.1', () => {
  console.log(`Notes on http://127.0.0.1:${server.address().port}`);
});
