#!/usr/bin/env node
// Looks through a project for leaked keys, open database rules and live services.
// Reads files only. Never prints a full secret. Node 20+, no dependencies.
// Usage: node scan.mjs [project folder]
import { execFileSync } from 'node:child_process';
import { readdir, readFile, stat } from 'node:fs/promises';
import { basename, extname, join, relative, resolve, sep } from 'node:path';

const SKIP = new Set(['node_modules', '.git', '.venv', 'venv', 'vendor', 'coverage', '__pycache__', '.cache', '.turbo', 'Pods', 'target']);
// Other hidden folders hold editor and tool files. These can hold code that ships.
const HIDDEN = new Set(['.github', '.next', '.nuxt', '.output', '.svelte-kit', '.vercel']);
const TEXT = new Set(['.js', '.mjs', '.cjs', '.ts', '.mts', '.tsx', '.jsx', '.vue', '.svelte', '.astro', '.html', '.json', '.yaml', '.yml', '.toml', '.py', '.rb', '.php', '.go', '.rs', '.java', '.kt', '.swift', '.dart', '.sql', '.rules', '.md', '.txt', '.sh', '.ini', '.cfg', '.pem', '.key', '.map', '.xml', '.plist', '.properties']);
const MAX_BYTES = 5_000_000;
const MAX_LINES = 60;

const SECRETS = [
  ['OpenAI key', /\bsk-(?:proj-|svcacct-|admin-)?(?!ant-|or-)[A-Za-z0-9_-]{24,}/g],
  ['Anthropic key', /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ['OpenRouter key', /\bsk-or-[A-Za-z0-9_-]{20,}/g],
  ['Stripe secret key', /\b[sr]k_live_[A-Za-z0-9]{16,}/g],
  ['Stripe webhook secret', /\bwhsec_[A-Za-z0-9+/=]{20,}/g],
  ['Supabase secret key', /\bsb_secret_[A-Za-z0-9_-]{16,}/g],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['GitHub token', /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})/g],
  ['Slack token', /\bxox[abprs]-[A-Za-z0-9-]{20,}/g],
  ['Private key', /-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----/g],
  ['Database password', /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^\s:@/'"`]+:[^\s@/'"`${}]+@[^\s/'"`]+/g],
];
const JWT = /\beyJ[A-Za-z0-9_-]{10,}\.(eyJ[A-Za-z0-9_-]{10,})\.[A-Za-z0-9_-]{10,}/g;
const PUBLIC_NAME = /\b(?:NEXT_PUBLIC|VITE|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|PUBLIC|GATSBY)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC)[A-Z0-9_]*/g;
const LIVE_SERVICE = /\b(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s'"`]+/g;

const isEnv = file => /^\.env(?:\.|$)/.test(basename(file)) || extname(file) === '.env';
const isSample = file => /(?:example|sample|template)/i.test(basename(file));
const isBrowser = file => /(?:^|\/)(?:public|static|dist|build|out|www|\.next\/static|\.output\/public)\//.test(`${file}`) || /\.html$/.test(file);
const mask = secret => `${secret.slice(0, 7)}…(${secret.length} characters)`;
const isPlaceholder = secret => /(?:your|example|placeholder|changeme|xxxx|\.\.\.|1234567890)/i.test(secret) || new Set(secret.slice(8)).size < 6;
const hostIsLocal = host => ['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]', 'host.docker.internal'].includes(host) || /\.(?:local|localhost|test)$/.test(host) || !host.includes('.');

async function* walk(root, folder = root) {
  for (const entry of await readdir(folder, { withFileTypes: true })) {
    const path = join(folder, entry.name);
    if (entry.isDirectory()) {
      if (!SKIP.has(entry.name) && (!entry.name.startsWith('.') || HIDDEN.has(entry.name))) yield* walk(root, path);
    } else if (entry.isFile() && (TEXT.has(extname(entry.name).toLowerCase()) || isEnv(entry.name))) {
      if (!/(?:package-lock|pnpm-lock|composer\.lock)/.test(entry.name)) yield relative(root, path).split(sep).join('/');
    }
  }
}

function git(root, ...args) {
  try { return execFileSync('git', ['-C', root, ...args], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], maxBuffer: 50_000_000 }); }
  catch { return null; }
}

function sqlFindings(files) {
  const found = [];
  const tables = new Map();
  const table = name => name.replaceAll('"', '').replace(/^public\./i, '').toLowerCase();
  const sorted = files.filter(([file]) => file.endsWith('.sql')).sort(([a], [b]) => a.localeCompare(b));
  if (!sorted.some(([file, text]) => /supabase/i.test(file) || /auth\.uid\(\)|row level security/i.test(text))) return found;
  for (const [file, raw] of sorted) {
    const text = raw.replace(/--.*$/gm, line => ' '.repeat(line.length));
    const at = index => text.slice(0, index).split('\n').length;
    for (const m of text.matchAll(/create\s+table\s+(?:if\s+not\s+exists\s+)?([\w".]+)/gi)) {
      const name = table(m[1]);
      if (name !== 'if' && !name.includes('.')) tables.set(name, { file, line: at(m.index), rls: false });
    }
    for (const m of text.matchAll(/alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?([\w".]+)\s+(enable|disable)\s+row\s+level\s+security/gi)) {
      const known = tables.get(table(m[1]));
      if (known) known.rls = m[2].toLowerCase() === 'enable';
    }
    for (const m of text.matchAll(/drop\s+table\s+(?:if\s+exists\s+)?([\w".]+)/gi)) tables.delete(table(m[1]));
    for (const m of text.matchAll(/create\s+policy[^;]*?(?:using|with\s+check)\s*\(\s*\(?\s*true\s*\)?\s*\)[^;]*/gi)) {
      // A policy for a private server role doesn't open anything to visitors.
      const role = /\bto\s+([\w",\s]+?)\s+(?:using|with)\b/i.exec(m[0])?.[1];
      if (role && !/\b(?:anon|authenticated|public)\b/i.test(role)) continue;
      found.push(['CHECK', file, at(m.index), 'Database policy that allows every row (true)']);
    }
  }
  // Some migrations turn the rules on in a loop, which can't be matched to table names here.
  const loop = sorted.find(([, text]) => /%I[^;]*enable\s+row\s+level\s+security/i.test(text));
  if (loop) {
    const names = [...tables].filter(([, { rls }]) => !rls).map(([name]) => name);
    if (names.length) found.push(['CHECK', loop[0], 0, `Row Level Security is turned on in a loop. Confirm it covers: ${names.join(', ')}`]);
    return found;
  }
  for (const [name, { file, line, rls }] of tables) {
    if (!rls) found.push(['CHECK', file, line, `Table "${name}" never turns on Row Level Security`]);
  }
  return found;
}

export async function scan(folder) {
  const root = resolve(folder);
  if (!(await stat(root)).isDirectory()) throw new Error(`${root} is not a folder.`);
  const tracked = git(root, 'ls-files', '-z', '.');
  const trackedFiles = new Set(tracked?.split('\0').filter(Boolean));
  const findings = [];
  const skipped = [];
  const services = new Map();
  const files = [];
  const seen = new Set();
  const add = (...finding) => {
    const key = finding.join('|');
    if (!seen.has(key)) { seen.add(key); findings.push(finding); }
  };

  for await (const file of walk(root)) {
    const path = join(root, file);
    if ((await stat(path)).size > MAX_BYTES) { skipped.push(file); continue; }
    const text = await readFile(path, 'utf8');
    files.push([file, text]);
    const lineAt = index => text.slice(0, index).split('\n').length;
    const place = isBrowser(file) ? 'in a file browsers can download' : trackedFiles.has(file) ? 'in a file saved to git' : 'in the project';
    // Keys belong in a private .env file, so one there is only a problem if git has it.
    const expected = isEnv(file) && !trackedFiles.has(file) && !isBrowser(file);

    if (!expected) {
      for (const [label, pattern] of SECRETS) {
        for (const m of text.matchAll(pattern)) {
          if (isPlaceholder(m[0]) || (label === 'Database password' && /@(?:localhost|127\.0\.0\.1|db|postgres)\b/.test(m[0]))) continue;
          const shown = label === 'Database password' ? `${m[0].split(':')[0]}://…` : label === 'Private key' ? '' : mask(m[0]);
          add('FOUND', file, lineAt(m.index), `${label} ${place} ${shown}`.trim());
        }
      }
      for (const m of text.matchAll(JWT)) {
        try {
          const role = JSON.parse(Buffer.from(m[1], 'base64url')).role;
          if (role === 'service_role') add('FOUND', file, lineAt(m.index), `Supabase service_role key ${place} (skips every database rule)`);
        } catch { /* Not a readable token. */ }
      }
    }
    if (isEnv(file)) {
      if (trackedFiles.has(file) && !isSample(file)) add('FOUND', file, 1, 'Environment file saved to git');
      for (const m of text.matchAll(LIVE_SERVICE)) {
        try {
          const { hostname } = new URL(m[0]);
          if (!hostIsLocal(hostname) && !isSample(file)) services.set(`${file}: ${hostname}`, true);
        } catch { /* Not a complete address. */ }
      }
    }
    for (const m of text.matchAll(PUBLIC_NAME)) add('CHECK', file, lineAt(m.index), `${m[0]} is sent to every visitor because of its prefix`);
    if (/\.rules$/.test(file)) {
      for (const m of text.matchAll(/allow\s+[\w,\s]+:\s*if\s+true\b/g)) add('CHECK', file, lineAt(m.index), 'Firebase rule that allows everyone');
      for (const m of text.matchAll(/allow\s+[\w,\s]+:\s*if\s+request\.auth\s*!=\s*null\s*;/g)) add('CHECK', file, lineAt(m.index), 'Firebase rule that allows any logged-in user');
    }
    if (/database\.rules\.json$/.test(file)) {
      for (const m of text.matchAll(/"\.(?:read|write)"\s*:\s*(?:true|"true"|"auth\s*!=\s*null")/g)) add('CHECK', file, lineAt(m.index), 'Firebase database rule that is open too widely');
    }
  }

  for (const finding of sqlFindings(files)) add(...finding);
  const past = git(root, 'log', '--all', '--diff-filter=A', '--name-only', '--format=', '--', '.env', '.env.*', '**/.env', '**/.env.*');
  for (const file of new Set(past?.split('\n').filter(name => name && !isSample(name)))) {
    if (!trackedFiles.has(file)) add('FOUND', file, 0, 'Environment file still in git history, even though it was removed');
  }
  return { findings, services: [...services.keys()], skipped, read: files.length, git: tracked !== null };
}

if (import.meta.main ?? process.argv[1]?.endsWith('scan.mjs')) {
  try {
    const { findings, services, skipped, read, git: hasGit } = await scan(process.argv[2] ?? '.');
    findings.sort(([a], [b]) => b.localeCompare(a));
    for (const [level, file, line, message] of findings.slice(0, MAX_LINES)) {
      console.log(`${level}  ${file}${line ? `:${line}` : ''}  ${message}`);
    }
    if (findings.length > MAX_LINES) console.log(`…and ${findings.length - MAX_LINES} more. Fix these first, then run it again.`);
    console.log(`\nRead ${read} files. ${findings.length} to look at.`);
    if (!hasGit) console.log('No git history here, so past commits were not checked.');
    if (skipped.length) console.log(`Too big to read: ${skipped.slice(0, 10).join(', ')}`);
    if (services.length) {
      console.log('\nLive services in the environment files. Do not run write tests until these point at test data:');
      for (const service of services) console.log(`  ${service}`);
    }
  } catch (error) {
    console.error(`Stopped: ${error.message}`);
    process.exitCode = 2;
  }
}
