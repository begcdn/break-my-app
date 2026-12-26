#!/usr/bin/env node
// Runs access checks against an app on this computer. Node 20+, no dependencies.
// Usage: node probe.mjs plan.json [--json results.json]
import { randomBytes } from 'node:crypto';
import { readFile, writeFile } from 'node:fs/promises';

const MAX_BURST = 30;
const TIMEOUT_MS = 15_000;

class PlanError extends Error {}

function localUrl(path, base) {
  let url;
  try { url = new URL(path, base); } catch { throw new PlanError(`Not a valid address: ${path}`); }
  const host = url.hostname;
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(host) || host.endsWith('.localhost');
  if (!/^https?:$/.test(url.protocol) || !local) {
    throw new PlanError(`${url.origin} is not on this computer. The probe only runs against local apps.`);
  }
  return url;
}

function fill(value, vars) {
  if (typeof value === 'string') {
    return value.replace(/\{\{(\w+)\}\}/g, (_, name) => {
      if (!(name in vars)) throw new PlanError(`{{${name}}} has no value. Capture it in an earlier step.`);
      return String(vars[name]);
    });
  }
  if (Array.isArray(value)) return value.map(item => fill(item, vars));
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, fill(item, vars)]));
  }
  return value;
}

const pick = (object, path) => path.split('.').reduce((at, key) => at?.[key], object);
const ok = response => response.status >= 200 && response.status < 300;

export async function run(plan) {
  if (!plan.testData) {
    throw new PlanError('Set "testData" to a sentence saying how you know this app is using test data. The probe creates and changes records.');
  }
  if (!Array.isArray(plan.checks) || !plan.checks.length) throw new PlanError('The plan has no checks.');
  localUrl(plan.base);

  const vars = { ...plan.vars, run: randomBytes(5).toString('hex') };
  const people = { anon: { headers: {}, cookies: new Map() } };
  for (const [name, person] of Object.entries(plan.users ?? {})) {
    if (name === 'anon') throw new PlanError('"anon" is reserved for requests made without logging in.');
    people[name] = { headers: person.headers ?? {}, cookies: new Map() };
  }

  async function request(spec, who = spec.as ?? 'anon') {
    const person = people[who];
    if (!person) throw new PlanError(`Unknown user "${who}".`);
    const { method = 'GET', path, headers = {}, body } = fill(
      { method: spec.method, path: spec.path, headers: spec.headers, body: spec.body }, vars);
    if (!path) throw new PlanError('A request is missing its path.');
    const url = localUrl(path, plan.base);
    const sent = new Headers({ ...fill(plan.headers ?? {}, vars), ...fill(person.headers, vars), ...headers });
    if (person.cookies.size) sent.set('cookie', [...person.cookies].map(([k, v]) => `${k}=${v}`).join('; '));
    if (body !== undefined && !sent.has('content-type')) sent.set('content-type', 'application/json');
    // Redirects are never followed, so a request cannot leave this computer.
    const response = await fetch(url, {
      method, headers: sent, redirect: 'manual', signal: AbortSignal.timeout(TIMEOUT_MS),
      body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
    });
    for (const cookie of response.headers.getSetCookie()) {
      const [pair] = cookie.split(';');
      const at = pair.indexOf('=');
      const name = pair.slice(0, at).trim();
      const value = pair.slice(at + 1).trim();
      if (!value || /;\s*max-age=0(?:;|$)/i.test(cookie)) person.cookies.delete(name);
      else person.cookies.set(name, value);
    }
    const text = await response.text();
    let json;
    try { json = JSON.parse(text); } catch { /* Not every response is JSON. */ }
    return { status: response.status, text, json, line: `${method} ${url.pathname}${url.search}` };
  }

  for (const [index, step] of (plan.setup ?? []).entries()) {
    const name = step.name ?? `step ${index + 1}`;
    const response = await request(step);
    const accepted = step.expect ? [step.expect].flat().includes(response.status) : response.status < 400;
    if (!accepted) throw new PlanError(`Setup "${name}" returned ${response.status}: ${response.text.slice(0, 200)}`);
    for (const [variable, path] of Object.entries(step.capture ?? {})) {
      const value = pick(response.json, path);
      if (value === undefined || value === null) throw new PlanError(`Setup "${name}" has no "${path}" in its response.`);
      vars[variable] = value;
    }
  }

  const identity = name => JSON.stringify([fill(people[name].headers, vars), [...people[name].cookies].sort()]);
  function mustDiffer(a, b) {
    if (identity(a) === identity(b)) {
      throw new PlanError(`"${a}" and "${b}" are sending the same login, so the result would mean nothing. Check the login steps.`);
    }
  }

  const need = (check, key) => {
    if (check[key] === undefined) throw new PlanError(`Check "${check.title}" needs "${key}".`);
    return check[key];
  };

  async function readCheck(check) {
    const marker = fill(need(check, 'marker'), vars);
    if (marker.length < 6) throw new PlanError(`Check "${check.title}" needs a longer, unique marker.`);
    const spec = need(check, 'request');
    // An app that repeats the request back would look like a leak.
    if (JSON.stringify(fill(spec, vars)).includes(marker)) {
      throw new PlanError(`Check "${check.title}" sends its own marker. Look for private text that is not in the request.`);
    }
    if (check.owner) {
      const control = await request(spec, check.owner);
      if (!ok(control) || !control.text.includes(marker)) {
        return [{ verdict: 'INCONCLUSIVE', why: `${check.owner} could not read it either (${control.status}), so the test itself is wrong.`, request: control.line }];
      }
    }
    const results = [];
    for (const who of need(check, 'attackers')) {
      if (check.owner) mustDiffer(check.owner, who);
      const response = await request(spec, who);
      const result = { who, request: response.line, status: response.status };
      if (ok(response) && response.text.includes(marker)) {
        results.push({ ...result, verdict: 'EXPOSED', why: `${who} received "${marker}".` });
      } else if ([301, 302, 303, 307, 308, 401, 403, 404].includes(response.status) && (check.owner || response.status !== 404)) {
        results.push({ ...result, verdict: 'BLOCKED', why: `${who} was turned away.` });
      } else if (ok(response) && check.owner) {
        results.push({ ...result, verdict: 'BLOCKED', why: `${who} got a reply without the private data.` });
      } else {
        results.push({ ...result, verdict: 'INCONCLUSIVE', why: `${response.status} does not show whether access was checked.` });
      }
    }
    return results;
  }

  async function writeCheck(check) {
    const owner = need(check, 'owner');
    const verify = need(check, 'verify');
    const contains = verify.contains && fill(verify.contains, vars);
    const missing = verify.missing && fill(verify.missing, vars);
    if (!contains === !missing) throw new PlanError(`Check "${check.title}" needs one of verify.contains or verify.missing.`);
    // Returns true if the change happened, false if not, null if the reply can't tell us.
    const changed = async () => {
      const response = await request(verify, owner);
      if (missing && [404, 410].includes(response.status)) return true;
      if (!ok(response)) return null;
      return contains ? response.text.includes(contains) : !response.text.includes(missing);
    };
    const spec = need(check, 'request');
    const results = [];
    for (const who of need(check, 'attackers')) {
      if (who !== owner) mustDiffer(owner, who);
      if (await changed() !== false) {
        results.push({ who, verdict: 'INCONCLUSIVE', why: 'The record was not in its starting state, so a change would prove nothing. Give each write check its own record.' });
        continue;
      }
      const response = await request(spec, who);
      const result = { who, request: response.line, status: response.status };
      const after = await changed();
      if (after === true) {
        results.push({ ...result, verdict: 'EXPOSED', why: `${owner}'s record really changed after ${who}'s request.` });
        break;
      }
      results.push(after === null
        ? { ...result, verdict: 'INCONCLUSIVE', why: `${owner} could not re-read the record afterwards.` }
        : { ...result, verdict: 'BLOCKED', why: `${owner}'s record did not change.` });
    }
    // A request that nobody can make proves nothing, so the owner has to succeed with it.
    const held = results.filter(result => result.verdict === 'BLOCKED' && result.who !== owner);
    if (held.length && !results.some(result => result.verdict === 'EXPOSED')) {
      const control = await request(spec, owner);
      if (await changed() !== true) {
        for (const result of held) {
          result.verdict = 'INCONCLUSIVE';
          result.why = `${owner} could not make this change either (${control.status}), so the test itself is wrong.`;
        }
      }
    }
    return results;
  }

  async function limitCheck(check) {
    const times = Math.min(check.times ?? 20, MAX_BURST);
    const who = check.as ?? 'anon';
    const seen = new Map();
    let line;
    for (let attempt = 1; attempt <= times; attempt++) {
      const response = await request(need(check, 'request'), who);
      line = response.line;
      seen.set(response.status, (seen.get(response.status) ?? 0) + 1);
      if (response.status === 429) {
        return [{ who, request: line, status: 429, verdict: 'BLOCKED', why: `Limited on attempt ${attempt}.` }];
      }
    }
    const statuses = [...seen].map(([status, count]) => `${count} × ${status}`).join(', ');
    const reached = [...seen.keys()].every(status => (check.normal ?? [200, 201, 400, 401]).includes(status));
    return [{ who, request: line, verdict: reached ? 'NO LIMIT SEEN' : 'INCONCLUSIVE', why: `${times} attempts, none limited (${statuses}).` }];
  }

  const kinds = { read: readCheck, write: writeCheck, limit: limitCheck };
  const results = [];
  for (const check of plan.checks) {
    if (!kinds[check.kind]) throw new PlanError(`Check "${check.title}" needs a kind: read, write or limit.`);
    let found;
    try {
      found = await kinds[check.kind](check);
    } catch (error) {
      if (error instanceof PlanError) throw error;
      found = [{ verdict: 'INCONCLUSIVE', why: `The request failed: ${error.cause?.code ?? error.message}` }];
    }
    for (const result of found) results.push({ title: check.title, kind: check.kind, ...result });
  }
  return results;
}

if (import.meta.main ?? process.argv[1]?.endsWith('probe.mjs')) {
  const [file, flag, output] = process.argv.slice(2);
  if (!file) {
    console.error('Usage: node probe.mjs plan.json [--json results.json]');
    process.exit(2);
  }
  try {
    const results = await run(JSON.parse(await readFile(file, 'utf8')));
    for (const result of results) {
      console.log(`${result.verdict.padEnd(14)}${result.title}${result.who ? ` [as ${result.who}]` : ''}`);
      console.log(`${' '.repeat(14)}${result.request ?? ''}${result.status ? ` -> ${result.status}` : ''}  ${result.why}`);
    }
    const count = verdict => results.filter(result => result.verdict === verdict).length;
    console.log(`\n${count('EXPOSED')} exposed, ${count('NO LIMIT SEEN')} without a limit, ${count('BLOCKED')} blocked, ${count('INCONCLUSIVE')} inconclusive`);
    if (flag === '--json' && output) await writeFile(output, `${JSON.stringify(results, null, 2)}\n`);
    process.exitCode = count('EXPOSED') || count('NO LIMIT SEEN') ? 1 : 0;
  } catch (error) {
    console.error(`Stopped: ${error.cause?.code ?? error.message}`);
    process.exitCode = 2;
  }
}
