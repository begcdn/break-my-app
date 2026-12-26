import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import test from 'node:test';
import { run } from '../skills/break-my-app/scripts/probe.mjs';
import { scan } from '../skills/break-my-app/scripts/scan.mjs';

const root = new URL('../', import.meta.url);
const examplePlan = JSON.parse(await readFile(new URL('examples/plan.json', root), 'utf8'));

async function withExample(t, name) {
  const child = spawn(process.execPath, [new URL(`examples/${name}/server.mjs`, root).pathname], { env: { ...process.env, PORT: '0' } });
  t.after(() => child.kill());
  const [line] = await once(child.stdout, 'data');
  return { ...examplePlan, base: /http:\S+/.exec(line)[0] };
}

async function withServer(t, handler) {
  const server = createServer(handler).listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  return `http://127.0.0.1:${server.address().port}`;
}

async function project(t, files) {
  const folder = await mkdtemp(join(tmpdir(), 'break-my-app-'));
  t.after(() => rm(folder, { recursive: true, force: true }));
  for (const [name, text] of Object.entries(files)) {
    await mkdir(dirname(join(folder, name)), { recursive: true });
    await writeFile(join(folder, name), text);
  }
  return folder;
}

const verdicts = results => results.map(({ title, who, verdict }) => [title, who, verdict]);
const people = { alice: { headers: { 'x-user': 'alice' } }, bob: { headers: { 'x-user': 'bob' } } };
const readPlan = (base, more = {}) => ({
  base, testData: 'test', users: people, vars: { secret: 'secret-text' },
  checks: [{ kind: 'read', title: 'read', owner: 'alice', attackers: ['bob'], marker: '{{secret}}', request: { path: '/x' } }], ...more,
});

test('finds every planted hole in the leaky app', async t => {
  const results = await run(await withExample(t, 'leaky-notes'));
  assert.deepEqual(verdicts(results).filter(([, , verdict]) => verdict !== 'BLOCKED'), [
    ["Read someone else's note", 'bob', 'EXPOSED'],
    ["Change someone else's note", 'bob', 'EXPOSED'],
    ["Delete someone else's note", 'bob', 'EXPOSED'],
    ['Open the admin user list', 'bob', 'EXPOSED'],
    ['Open the admin user list', 'anon', 'EXPOSED'],
    ['Make yourself an admin', 'bob', 'EXPOSED'],
    ['Guess passwords without being slowed down', 'anon', 'NO LIMIT SEEN'],
  ]);
});

test('raises no false alarm on the fixed app', async t => {
  const results = await run(await withExample(t, 'fixed-notes'));
  assert.equal(results.length, 10);
  assert.ok(results.every(result => result.verdict === 'BLOCKED'), JSON.stringify(results));
});

test('refuses addresses that are not on this computer', async () => {
  for (const base of ['https://example.com', 'http://localhost.example.com', 'http://192.168.1.5', 'http://localhost@example.com']) {
    await assert.rejects(run(readPlan(base)), /not on this computer/);
  }
  const sneaky = readPlan('http://localhost:1');
  sneaky.setup = [{ path: '//example.com/x' }];
  await assert.rejects(run(sneaky), /not on this computer/);
});

test('does not follow redirects', async t => {
  let visits = 0;
  const other = await withServer(t, (req, res) => { visits++; res.end('secret-text'); });
  const base = await withServer(t, (req, res) => {
    if (req.headers['x-user'] === 'alice') return res.end('secret-text');
    res.writeHead(302, { location: other }).end();
  });
  assert.equal((await run(readPlan(base)))[0].verdict, 'BLOCKED');
  assert.equal(visits, 0);
});

test('needs a statement about test data', async () => {
  await assert.rejects(run(readPlan('http://localhost:1', { testData: '' })), /testData/);
});

test('a broken test is never reported as blocked', async t => {
  const missing = await withServer(t, (req, res) => res.writeHead(404).end());
  assert.equal((await run(readPlan(missing)))[0].verdict, 'INCONCLUSIVE');
  const crashing = await withServer(t, (req, res) => req.headers['x-user'] === 'alice' ? res.end('secret-text') : res.writeHead(500).end());
  assert.equal((await run(readPlan(crashing)))[0].verdict, 'INCONCLUSIVE');
  assert.equal((await run(readPlan('http://127.0.0.1:1')))[0].verdict, 'INCONCLUSIVE');
  const write = { kind: 'write', title: 'write', owner: 'alice', attackers: ['bob'],
    request: { method: 'PATCH', path: '/wrong' }, verify: { path: '/x', contains: 'changed' } };
  const ignored = await withServer(t, (req, res) => req.url === '/x' ? res.end('original') : res.writeHead(404).end());
  assert.equal((await run(readPlan(ignored, { checks: [write] })))[0].verdict, 'INCONCLUSIVE');
});

test('stops when both users share a login or the marker is in the request', async t => {
  const base = await withServer(t, (req, res) => res.end('secret-text'));
  await assert.rejects(run(readPlan(base, { users: { alice: {}, bob: {} } })), /same login/);
  const echo = readPlan(base);
  echo.checks[0].request.path = '/search?q={{secret}}';
  await assert.rejects(run(echo), /its own marker/);
});

test('finds misplaced keys without printing them', async t => {
  // Built in pieces so this file never looks like it holds real keys.
  const stripe = ['sk', 'live', 'a8Kd72LmQp04XzVb91NcRt'].join('_');
  const encode = value => Buffer.from(JSON.stringify(value)).toString('base64url');
  const jwt = role => `${encode({ alg: 'HS256', typ: 'JWT' })}.${encode({ role, iss: 'supabase' })}.c2lnbmF0dXJlLWhlcmU`;
  const folder = await project(t, {
    'src/pay.ts': `const key = "${stripe}";`,
    'src/db.ts': `const a = "${jwt('service_role')}";\nconst b = "${jwt('anon')}";`,
    'src/ai.ts': 'const key = process.env.NEXT_PUBLIC_OPENAI_API_KEY;',
    '.env': `STRIPE=${stripe}\nDATABASE_URL=postgres://u:p4ssw0rd@db.abc.example.com:5432/app\nLOCAL=http://localhost:3000`,
    'README.md': 'Set OPENAI_API_KEY=sk-your-key-goes-here-1234567890',
  });
  const { findings, services } = await scan(folder);
  assert.deepEqual(findings.map(([level, file, line]) => [level, file, line]).sort(), [
    ['CHECK', 'src/ai.ts', 1], ['FOUND', 'src/db.ts', 1], ['FOUND', 'src/pay.ts', 1],
  ]);
  assert.ok(!JSON.stringify({ findings, services }).includes(stripe));
  assert.ok(!JSON.stringify({ findings, services }).includes('p4ssw0rd'));
  assert.deepEqual(services, ['.env: db.abc.example.com']);
});

test('finds environment files in git, including removed ones', async t => {
  const folder = await project(t, { '.env': 'A=1', 'app/.env.local': 'B=2', '.env.example': 'A=' });
  const git = (...args) => execFileSync('git', ['-C', folder, '-c', 'user.name=t', '-c', 'user.email=t@example.test', '-c', 'commit.gpgsign=false', ...args], { stdio: 'pipe' });
  git('init'); git('add', '-A'); git('commit', '-m', 'one'); git('rm', '--cached', '.env'); git('commit', '-m', 'two');
  const { findings } = await scan(folder);
  assert.deepEqual(findings.map(([, file, , message]) => [file, message.includes('history')]).sort(), [['.env', true], ['app/.env.local', false]]);
});

test('finds open Supabase and Firebase rules', async t => {
  const folder = await project(t, {
    'supabase/migrations/1.sql': 'create table public.notes (id int);\ncreate table orders (id int);\ncreate table "tags" (id int);\nalter table notes enable row level security;\ncreate policy "all" on notes for select using (true);',
    'supabase/migrations/2.sql': 'alter table public.tags enable row level security;\ncreate policy "own" on tags using (auth.uid() = owner);',
    'firestore.rules': 'match /a/{id} { allow read, write: if true; }\nmatch /b/{id} { allow read: if request.auth != null; }\nmatch /c/{id} { allow read: if request.auth != null && request.auth.uid == id; }',
  });
  const { findings } = await scan(folder);
  assert.deepEqual(findings.map(([, file, line]) => `${file}:${line}`).sort(), [
    'firestore.rules:1', 'firestore.rules:2', 'supabase/migrations/1.sql:2', 'supabase/migrations/1.sql:5',
  ]);
});

test('understands server-only policies and rules turned on in a loop', async t => {
  const folder = await project(t, {
    'supabase/migrations/1.sql': 'create table notes (id int);\ncreate table orders (id int);',
    'supabase/migrations/2.sql': "execute format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', name);\ncreate policy backend on notes to my_server using (true) with check (true);",
    '.tool/copy.sql': 'create table junk (id int);\nalter table x enable row level security;',
  });
  const { findings } = await scan(folder);
  assert.equal(findings.length, 1);
  assert.match(findings[0][3], /loop.*notes, orders/);
});
