import { spawnSync } from 'node:child_process';
import { readFileSync, writeFileSync } from 'node:fs';
import assert from 'node:assert/strict';
import net from 'node:net';
import { rowIds } from '../.h/b/scripts/v02-provider-kit/runner.mjs';
import { obligations } from '../.h/b/scripts/v02-provider-kit/read-write/runner.mjs';

const read = (path) => readFileSync(path, 'utf8');
const cases = JSON.parse(read('.h/cases.json')).filter(
  (c) => !process.env.GATE_CASE || c.label === process.env.GATE_CASE,
);
for (const variant of ['ordinary', 'restricted', 'reader', 'writer']) {
  const url = new URL(process.env[variant]);
  assert.equal(url.hostname, '127.0.0.1');
  assert.equal(url.protocol, 'http:');
  assert(/^\/scopes\/[0-9a-f-]{36}\/$/.test(url.pathname));
}
assert.equal(
  new Set(['ordinary', 'restricted', 'reader', 'writer'].map((key) => process.env[key])).size,
  4,
);
const gate = read('.h/executable').trim();
// Gate and kit subjects are allocated through the public ordinary scope API.
const fixtures = {
  ordinary: 'current-state restore, two effects and two active snapshots per caller',
  restricted: 'isolated ordinary scope, caller identity proposals and guards disabled',
  bounded: 'ordinary scope with retention and snapshot capacity both set to two',
  reader: 'read-only ordinary scope with point selectors',
  writer: 'fresh ordinary scope for Issue writes',
};
const profiles = {
  'read-only': { scope: 'reader', flags: ['--allow-refusal-probes'], ids: rowIds },
  'read-write': {
    scope: 'writer',
    flags: ['--allow-writes', '--subject', 'conformance/subject.json'],
    ids: obligations.map((o) => o.id),
  },
};
function child(command, args, extra = {}) {
  const result = spawnSync(command, args, {
    env: { ...process.env, ...extra },
    encoding: 'utf8',
    timeout: 180000,
    maxBuffer: 8 << 20,
  });
  if (result.error || result.signal) throw Error(`driver failed: ${result.error?.code ?? result.signal}`);
  return result;
}
function observation(routes, verb, relative, status) {
  const matches = routes.filter(
    ([, method, pattern]) =>
      method.toUpperCase() === verb &&
      new RegExp('^' + pattern.replace(/\{[^}]+\}/g, '.+') + '$').test(relative),
  );
  const specific = matches.sort((a, b) => b[2].length - a[2].length)[0];
  const operation =
    relative === '/'
      ? 'signpost'
      : relative === '/sys/capabilities'
        ? 'capabilities'
        : (specific?.[0] ?? 'unmatched');
  return `${verb} ${operation} ${status}`;
}
function runGate(ordinary, restricted, registrations = cases, focus = process.env.GATE_CASE) {
  const result = child(gate, ['--exact', 'tier1_gate', '--nocapture'], { ordinary, restricted, GATE_CASE: focus ?? '' });
  assert.equal(result.status, 0, 'gate did not finish');
  assert.equal(
    result.stdout.split('\n').filter((line) => line.startsWith('test result: ok. 1 passed')).length,
    1,
  );
  const rows = [],
    inventory = [],
    routes = [];
  let current;
  for (const line of result.stdout.split('\n')) {
    const [tag, ...fields] = line.split('\t');
    if (['ROW', 'RULE', 'CORE', 'LEDGER', 'ROUTE', 'CODE', 'LEGACY'].includes(tag)) inventory.push(line);
    if (tag === 'ROUTE') routes.push(fields);
    if (tag === 'BEGIN') {
      assert(!current);
      const registration = registrations[rows.length];
      assert.equal(fields[0], registration.label);
      current = { case: fields[0], requests: [] };
    }
    if (tag === 'WIRE') {
      const [verb, path, status] = fields;
      const base = new URL(registrations[rows.length].variant === 'restricted' ? restricted : ordinary);
      assert(path.startsWith(base.pathname));
      const relative = '/' + path.slice(base.pathname.length);
      current.requests.push(observation(routes, verb, relative, status));
    }
    if (tag === 'END') {
      const [verdict, detail] = fields;
      assert(['pass', 'fail'].includes(verdict));
      current.verdict = verdict;
      if (verdict === 'pass') current.claimed = detail ? detail.split(',') : [];
      else current.gap = detail;
      rows.push(current);
      current = undefined;
    }
  }
  assert.equal(rows.length, registrations.length);
  assert(!current);
  return { rows, inventory, routes };
}
// Retain the registered order. Shared direct cases keep the upstream seeds.
// Import cases each own their whole source export, including the end count.
function runIsolated(subjects) {
  const rows = [];
  let surface;
  let next = 0;
  for (const registration of cases) {
    const address = registration.label.startsWith('import') ? subjects[next++] : process.env.ordinary;
    const run = runGate(address, process.env.restricted, [registration], registration.label);
    if (surface) {
      assert.deepEqual(run.routes, surface.routes);
      assert.deepEqual(run.inventory, surface.inventory);
    } else surface = run;
    rows.push(...run.rows);
  }
  assert.equal(next,subjects.length);
  return { rows, inventory: surface.inventory, routes: surface.routes };
}
async function discovery(scope) {
  try {
    const options = { headers:{connection:'close'},redirect: 'error', signal: AbortSignal.timeout(3000) };
    const signpost = await fetch(scope, options);
    if (signpost.status !== 200) return false;
    const doc = await signpost.json();
    if (doc.version !== '0.2.3' || !doc.links || (doc.scope && doc.scope !== scope)) return false;
    const reply = await fetch(new URL('sys/capabilities', scope), options);
    if (reply.status !== 200) return false;
    const capabilities = await reply.json();
    return !!(capabilities.body?.core && capabilities.body?.scope);
  } catch {
    return false;
  }
}
function runKit(profile, scope, routes) {
  const offset = read('.h/observations').length;
  const { flags, ids } = profiles[profile];
  const args = [
    'conformance/kit.mjs',
    '--spec',
    'v0.2',
    '--profile',
    profile,
    ...(profile==='read-only' && scope===process.env.reader ? ['--provider',process.cwd()+'/conformance/provider.mjs'] : ['--scope',scope,'--token-env','BPIM_SECRET']),
    ...flags,
  ];
  writeFileSync('.h/steps','');
  const result = child(process.execPath, args, {BPIM_PROFILE_URL:scope});
  const report = JSON.parse(result.stdout);
  assert.equal(result.status, report.exitCode);
  assert([0, 1, 2, 3].includes(report.exitCode));
  assert.deepEqual(
    report.obligations.map((o) => o.id),
    ids,
  );
  assert.equal(new Set(ids).size, ids.length);
  const requests = read('.h/observations')
    .slice(offset)
    .trim()
    .split('\n')
    .filter(Boolean)
    .map((line) => observation(routes, ...line.split('\t')));
  const steps=read('.h/steps').trim().split('\n').filter(Boolean).map(line=>line.split('\t'));
  let cursor=offset;
  const spans=new Map();
  const all=read('.h/observations');
  for (const [name,point] of steps) {
    const last=Number(point);
    assert(last>=cursor && last<=all.length);
    // The restart lifecycle can repeat a progress callback at the same
    // byte boundary. It cannot add a second result or consume new traffic.
    if (name==='core.restart' && spans.has(name) && cursor===last) continue;
    assert(!spans.has(name));
    spans.set(name,all.slice(cursor,last).split('\n').filter(Boolean).map(line=>observation(routes,...line.split('\t'))));
    cursor=last;
  }
  if (scope===process.env[profiles[profile].scope]){
    assert.equal(report.lifecycle.cleanup,'pass');
    assert.equal(spans.size,ids.length);
  }
  const rows = report.obligations.map(({id,state,required,reason})=>({
    id,state,required,requests:spans.get(id)??[],
    ...(reason?{reason:reason.replace(/https?:\/\/[^\s"']+/g,'[endpoint]').replace(/[0-9a-f]{8}-[0-9a-f-]{27}/ig,'[resource]').slice(0,210)}:{})
  }));
  return {
    profile,
    exit: result.status,
    lifecycle:report.lifecycle,
    cleanup:all.slice(cursor).trim().split('\n').filter(Boolean).map(line=>observation(routes,...line.split('\t'))),
    requests,
    rows,
  };
}
// Bind then close our own ephemeral port. The wrong scope uses the same live router.
const socket = net.createServer();
await new Promise((resolve) => socket.listen(0, '127.0.0.1', resolve));
const dead = `http://127.0.0.1:${socket.address().port}/scopes/absent/`;
await new Promise((resolve) => socket.close(resolve));
const wrong = new URL('/scopes/absent/', process.env.ordinary).href;
const controls = [];
// A provider-owned resource checked independently by the typed Rust client before
// this process starts also establishes a positive authenticated HTTP control.
const known = new URL('casefile', process.env.protected);
const auth = { Authorization: `Bearer ${process.env.BPIM_SECRET}` };
const positive = await fetch(known, { headers: auth, redirect: 'error' });
assert.equal(positive.status, 200);
await positive.arrayBuffer();
const negative = await fetch(known, { headers: { Authorization: 'Bearer invalid' }, redirect: 'error' });
assert([401, 403, 404].includes(negative.status));
await negative.arrayBuffer();
const setup = { authenticated: positive.status, invalidBearer: negative.status };
for (const [name, url] of [
  ['dead', dead],
  ['wrong', wrong],
]) {
  assert.equal(await discovery(url), false);
  const { rows, routes } = runGate(url, url);
  const positive = rows.filter((r) => r.verdict === 'pass');
  assert(
    positive.every(
      (r) => r.case === 'emittable problem codes' && !r.requests.length && !r.claimed.length,
    ),
  );
  const kits = Object.keys(profiles).map((profile) => runKit(profile, url, routes));
  assert(
    kits.every(
      (k) => k.exit !== 0 && k.rows.some((r) => r.id === 'core.discovery' && r.state !== 'pass'),
    ),
  );
  controls.push({
    name,
    attempts: rows.length,
    wirePasses: 0,
    kitExits: kits.map((k) => k.exit),
    uncredited: kits.flatMap((k) => k.rows.filter((r) => r.state === 'pass').map((r) => r.id)),
  });
}
const identified = {};
for (const variant of ['ordinary', 'restricted', 'reader', 'writer'])
  identified[variant] = await discovery(process.env[variant]);
const subjects = JSON.parse(process.env.BPIM_GATE_SCOPES);
assert.equal(subjects.length, cases.filter(({ label }) => label.startsWith('import')).length);
assert.equal(new Set([...subjects,process.env.ordinary,process.env.restricted,process.env.reader,process.env.writer]).size,subjects.length+4);
for (const address of subjects) {
  const endpoint = new URL(address);
  assert.equal(endpoint.origin, new URL(process.env.ordinary).origin);
  assert(/^\/scopes\/[0-9a-f-]{36}\/$/.test(endpoint.pathname));
  assert(await discovery(address));
}
async function profileDocument(scope){
  const link=await fetch(scope,{redirect:'error',headers:{connection:'close'}});
  assert.equal(link.status,200);
  const home=await link.json();
  assert.equal(home.scope,scope);
  assert.equal(home.base,scope);
  assert.equal(home.links.serviceMeta,new URL('sys/capabilities',scope).href);
  const reply=await fetch(home.links.serviceMeta,{redirect:'error',headers:{connection:'close'}});
  assert.equal(reply.status,200);
  const caps=await reply.json();
  assert.equal(caps.id.id,'sys/capabilities');
  assert.equal(caps.type,'capabilities');
  assert.equal(reply.headers.get('etag'),JSON.stringify(caps.id.rev));
  const again=await fetch(home.links.serviceMeta,{headers:{connection:'close','if-none-match':reply.headers.get('etag')},redirect:'error'});
  assert.equal(again.status,304);
  assert.equal((await again.arrayBuffer()).byteLength,0);
  return {version:home.version,revision:home.revision,selfLink:true,authoredType:caps.type,conditional:again.status,body:caps.body};
}
const documents={};
for(const name of ['ordinary','restricted','reader','writer']) documents[name]=await profileDocument(process.env[name]);
const offset = read('.h/observations').length;
const { rows, inventory, routes } = runIsolated(subjects);
if (!process.env.GATE_CASE) assert(rows.some((row) => row.requests.length));
const received = read('.h/observations')
  .slice(offset)
  .trim()
  .split('\n')
  .filter(Boolean)
  .map((line) => observation(routes, ...line.split('\t')));
assert.deepEqual(
  rows.flatMap((row) => row.requests),
  received,
  'client/server receipt mismatch',
);
writeFileSync('.h/surface', inventory.join('\n') + '\n');
for (const [i, row] of rows.entries()) {
  if (row.case === 'emittable problem codes') {
    assert(!row.requests.length && !row.claimed?.length);
    row.state = 'static';
  } else if (row.verdict === 'fail') row.state = 'failed';
  else if (
    !identified[cases[i].variant] ||
    (cases[i].fixture === 'bounded' && (cases[i].variant !== 'ordinary' || !identified.ordinary)) ||
    !row.requests.some((req) => !req.includes(' capabilities '))
  )
    row.state = 'unverified';
  else row.state = 'candidate';
}
const kits = Object.entries(profiles).map(([profile, { scope }]) => {
  const kit = runKit(profile, process.env[scope], routes);
  assert(kit.requests.length > 0);
  kit.eligible = identified[scope] && kit.exit === 0;
  return kit;
});
// A raw registration may assert more than it actually drove. Retain the
// original claim for review and join each item to its own witnessed operation.
const surface = inventory.filter((line) => line.startsWith('ROW\t')).map((line) => line.split('\t')[1]);
for (const row of rows) {
  row.witnessed = [];
  for (const claim of row.claimed ?? []) {
    assert(surface.includes(claim));
    const [, operation, , status] = claim.split('/');
    const witnessed = row.requests.some((request) => {
      const [, actual, observed] = request.split(' ');
      return operation === actual && (status ? status === observed : /^2\d\d$/.test(observed));
    });
    if (row.state === 'candidate' && witnessed) row.witnessed.push(claim);
  }
}
const denominator = surface.map((id) => ({
  id,
  cases: rows.filter((r) => r.witnessed.includes(id)).map((r) => r.case),
}));
const extra=process.env.GATE_CASE ? null : await (await import('./probes.mjs')).exercise(documents);
const output = process.env.GATE_CASE ? '.h/focused.json' : '.h/results.json';
writeFileSync(
  output,
  JSON.stringify({ setup, documents, fixtures, controls, identified, rows, denominator, kits, extra }, null, 2) + '\n',
);
