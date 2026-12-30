import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import { rowIds } from '../.h/b/scripts/v02-provider-kit/runner.mjs';
import { obligations } from '../.h/b/scripts/v02-provider-kit/read-write/runner.mjs';

const read = (file) => readFileSync(file, 'utf8');
const upstream = (file) => read('.h/b/' + file);
const lines = (file) => upstream(file).split('\n');
const json = (file) => JSON.parse(upstream(file));
const surface = read('.h/surface')
  .trimEnd()
  .split('\n')
  .map((line) => line.split('\t'));
const select = (kind) => surface.filter(([tag]) => tag === kind).map((row) => row.slice(1));
const results = JSON.parse(read(process.argv[2] ?? '.h/results.json'));
const cases = JSON.parse(read('.h/cases.json'));
const unique = (values) => {
  assert.equal(new Set(values).size, values.length, 'duplicate source or result');
  return values;
};
const ids = new Set();
const inventory = [
  [
    'key',
    'source',
    'profile',
    'applicability',
    'reason',
    'behavior',
    'evidence',
    'observation',
    'upstream reference',
  ],
];
const states = [['key', 'state', 'gap']];
const core = 'specs/generated/core.lumen';
const manual = 'specs/generated/core.md';
const openapi = 'specs/generated/openapi/core.openapi.json';
const gate = 'conformance/gate/tests/gate.rs';
const wire = 'wire';
const pending = ['open', 'independent assertion outstanding'];
const checks = new Map();
// The release gate joins by evidence ID. A raw upstream pass cannot fill independent rows.
const readOnlyChecks = lines('scripts/v02-provider-kit/runner.mjs');
for (const [i, line] of readOnlyChecks.entries()) {
  const match = line.match(/^    "([^"]+)": async /);
  if (match) checks.set(match[1], i + 1);
}
function add(
  key,
  source,
  profile,
  applies,
  reason,
  behavior,
  observation = wire,
  reference = '-',
  outcome = pending,
) {
  if (profile === 'core' && key.startsWith('core/')) {
    if (
      observation === wire &&
      /crash|durable|immutable|never reuse|atomicity|permanent|transaction|provenance/i.test(behavior)
    )
      observation = 'sequence + storage inspection';
    if (/never (inspect|parse)|never interpreted|does not interpret|opaque/.test(behavior))
      observation = 'wire + implementation review';
    if (
      applies === 'required' &&
      /\b(IF|when|where|offered|advertised|only if|unless|optional|under `|if)\b/i.test(behavior)
    ) {
      applies = 'conditional';
      reason = `evaluate the named model or feature before exercising ${key}`;
    }
  }
  assert(!ids.has(key), `duplicate ${key}`);
  ids.add(key);
  assert(source && behavior && reason && applies);
  inventory.push([
    key,
    source,
    profile,
    applies,
    reason,
    behavior,
    `evidence/${key}`,
    observation,
    reference,
  ]);
  states.push([key, ...outcome]);
}
// Upstream Rust emits its own surfaces. Independently walk the original documents.
const hash = (text) => {
  let value = 0xcbf29ce484222325n;
  for (const byte of Buffer.from(text))
    value = BigInt.asUintN(64, (value ^ BigInt(byte)) * 0x100000001b3n);
  return value.toString(16).padStart(16, '0');
};
const ledger = new Map();
for (const [kind, reference, text] of select('LEDGER')) {
  assert(!ledger.has(hash(text)));
  ledger.set(hash(text), `ledger ${kind} ${reference}`);
}
const backlog = new Map();
lines('conformance/requirements.tsv').forEach((line, i) => {
  if (!line || line.startsWith('#')) return;
  const [id, state, , tests, , opening] = line.split('\t');
  assert(!ledger.has(id) && !backlog.has(id));
  backlog.set(id, { opening, reference: `requirements.tsv:${i + 1} ${state} ${tests}` });
});
const anchors = [];
function requirements(pack, path) {
  const doc = lines(path);
  doc.forEach((line, i) => {
    const match = line.match(/^#+ \[([\w.-]+)\] (.+)$/);
    if (!match) return;
    const [, name, title] = match;
    const source = `${path}:${i + 1}`;
    if (pack === 'core') anchors.push({ name, source });
    else {
      add(`${pack}/${name}`, source, pack, 'conditional', `if ${pack} installed`, title);
      for (let j = i + 1; j < doc.length && !doc[j].startsWith('#'); j++) {
        if (doc[j].trim() && !doc[j].startsWith('```'))
          add(
            `${pack}/${name}/${j + 1}`,
            `${path}:${j + 1}`,
            pack,
            'conditional',
            `if ${pack} installed`,
            doc[j],
          );
      }
    }
  });
}
requirements('core', 'specs/src/core/core.lumen.md');
const normative = select('CORE').map(([text]) => text);
// Verify anchor order and opening words against the authored, pre-generation source.
const sourceRules = lines('specs/src/core/core.lumen.md');
for (const [i, anchor] of anchors.entries()) {
  const start = Number(anchor.source.split(':').at(-1));
  const first = sourceRules.slice(start).find((line) => line.trim());
  const normalize = (line) =>
    line
      .replace(/\[\[([^#]+)#([^\]]+)\]\]/g, '$2')
      .replaceAll('`', '')
      .slice(0, 18);
  assert.equal(normalize(first), normalize(normative[i]), anchor.name);
}
unique(normative);
assert.equal(anchors.length, normative.length);
const generated = [];
lines(core).forEach((line, i) => {
  if (!line.trimStart().startsWith('/// normative:')) return;
  const text = line.split('/// normative:')[1].trim();
  const { name, source } = anchors[generated.length];
  const id = hash(text);
  const entry = backlog.get(id);
  if (entry) assert(text.startsWith(entry.opening), `opening drift ${id}`);
  const ref = ledger.get(id) ?? entry?.reference;
  assert(ref, `uncatalogued ${id}`);
  const locator = `${core}:${i + 1} ${source}`;
  const key = `core/${name}`;
  add(
    key,
    locator,
    'core',
    'required',
    'Core rule including its stated predicates',
    text,
    wire,
    `${id} ${ref}`,
  );
  // Keep the full parent as context for dependent clauses, nested lists and exceptions.
  const clauses = text
    .split(
      /(?:;\s+|(?<=[.!?])\s+(?=[A-Z`])|\s+•\s+|\s+—\s+|, (?:but |and |or )(?=(?:MUST|SHALL|where|when|if|under|the )))/,
    )
    .filter(Boolean);
  if (clauses.length > 1)
    clauses.forEach((clause, index) => {
      add(
        `${key}/${index + 1}`,
        locator,
        'core',
        'conditional',
        `apply in context of ${key}`,
        clause,
        wire,
        id,
      );
    });
  generated.push(text);
});
assert.deepEqual(generated, normative);
assert.equal(ledger.size + backlog.size, generated.length);
const predicates = [
  [
    'stable for all; permanent forbids reuse except revival as itself; reusable permits remint',
    'wire + durable state',
  ],
  ['type for every resource; frozen pair when authority pinned', 'wire sequence'],
  ['all stored resources', 'round trip'],
  ['all classes independent of revision model', 'discovery + representation'],
  [
    'versioned changes iff state changes; unversioned absence except intrinsic validators',
    'wire sequence',
  ],
  ['always discover; address prior revisions when offered', 'discovery + wire sequence'],
  ['all jointly committed effects', 'multi-effect commit'],
  ['each request and all resulting effects', 'correlated requests and commits'],
  ['every commit, failed and unchanged writes excluded', 'crash recovery + storage inspection'],
  ['each change, including replication', 'storage audit + immutable replay'],
  ['changes offered or absent; retain records either way', 'capability + feed + storage audit'],
  ['export offered', 'concurrent export and cursor replay'],
  ['all authorization views', 'differential hidden/missing reads'],
  [
    'delete offered; permanent retains identity, permanent plus versioned retains tombstone, reusable retains neither',
    'wire + persistence inspection',
  ],
];
const rules = select('RULE');
assert.equal(rules.length, 14);
const doc = lines(manual);
for (const [n, text] of rules) {
  const line = doc.findIndex((l) => l.startsWith(`${n}. ${text.split('[')[0]}`));
  const [reason, observation] = predicates[Number(n) - 1];
  assert(line >= 0, `guarantee ${n}`);
  const branches = text.split(/(?<=\.) (?=[A-Z])|; |, and (?=where|under)| — (?=under|never)|, though /);
  if (branches.length > 1)
    branches.forEach((part, i) => {
      add(
        `section4/${n}/${i + 1}`,
        `${manual}:${line + 1}`,
        'core',
        'conditional',
        `${reason} (section4/${n})`,
        part,
        observation,
      );
    });
  add(
    `section4/${n}`,
    `${manual}:${line + 1}`,
    'core',
    [5, 11, 12, 14].includes(+n) ? 'conditional' : 'required',
    reason,
    text,
    observation,
  );
}
const narrative = 'specs/generated/bdp.md';
lines(narrative).forEach((line, i) => {
  if (/\b(MUST|SHOULD|SHALL|REQUIRED|NEVER)\b/.test(line))
    add(
      `protocol/${i + 1}`,
      `${narrative}:${i + 1}`,
      'protocol',
      'conditional',
      'subject to referenced Core declaration',
      line,
    );
});
const binding = doc.findIndex((l) => l.startsWith('# Appendix D.'));
assert(binding > 0);
let section;
doc.forEach((line, i) => {
  if (i < binding || !line.trim()) return;
  if (line.startsWith('## ')) section = line.split(' ')[1];
  else if (section && !/^\|[ -:|]+$/.test(line))
    add(
      `binding/${section}/${i + 1}`,
      `${manual}:${i + 1}`,
      'http',
      'binding',
      `HTTP ${section}, subject to stated preconditions`,
      line,
    );
});
assert.equal(section, 'D.10');
const api = json(openapi);
const derived = [],
  routes = [];
for (const [path, item] of Object.entries(api.paths)) {
  for (const [method, op] of Object.entries(item)) {
    if (!op.operationId) continue;
    const name = op.operationId;
    const source = `${openapi}#/paths/${path.replaceAll('/', '~1')}/${method}`;
    for (const [i, input] of (op.parameters ?? []).entries()) {
      add(
        `input/${name}/${i}`,
        `${source}/parameters/${i}`,
        'http',
        'conditional',
        `when ${name} is offered`,
        JSON.stringify(input),
      );
    }
    if (op.requestBody)
      add(
        `input/${name}/body`,
        `${source}/requestBody`,
        'http',
        'conditional',
        `on ${name}`,
        JSON.stringify(op.requestBody),
      );
    const request = `${method.toUpperCase()} ${path}`;
    routes.push([name, method.toUpperCase(), path].join('\t'));
    add(`route/${name}`, source, 'http', 'required', 'declared route', request);
    derived.push(`op/${name}`);
    add(
      `op/${name}`,
      source,
      'issue',
      'required',
      'positive path required by issue 6',
      `${request} ${op.summary ?? name}`,
    );
    for (const [status, response] of Object.entries(op.responses)) {
      if (Number(status) < 400 || !/^\d+$/.test(status)) {
        add(
          `reply/${name}/${status}`,
          `${source}/responses/${status}`,
          'http',
          'conditional',
          `on ${name} ${status}`,
          JSON.stringify(response),
        );
        continue;
      }
      const key = `op/${name}/fault/${status}`;
      derived.push(key);
      add(
        key,
        `${source}/responses/${status}`,
        'http',
        'conditional',
        'when declared fault is provoked',
        `${request} ${status} ${response.description ?? response.$ref}`,
      );
    }
  }
}
assert.deepEqual(
  unique(routes).sort(),
  select('ROUTE')
    .map((row) => row.join('\t'))
    .sort(),
);
assert.deepEqual(unique(derived).sort(), select('ROW').flat().sort());
assert.deepEqual(
  results.denominator.map((row) => row.id),
  select('ROW').flat(),
);
for (const { id, cases: labels } of results.denominator) {
  assert.deepEqual(
    labels,
    results.rows.filter((row) => row.witnessed.includes(id)).map((row) => row.case),
  );
}
assert.deepEqual(results.setup, { authenticated: 200, invalidBearer: 401 });
assert.deepEqual(
  results.controls.map((control) => control.name),
  ['dead', 'wrong'],
);
for (const control of results.controls) {
  assert.equal(control.attempts, cases.length);
  assert.equal(control.wirePasses, 0);
  assert(control.kitExits.length === 2 && control.kitExits.every((exit) => exit !== 0));
}
for (const [problem] of select('CODE')) {
  add(
    `problem/${problem}`,
    'specs/generated/schema/core.schema.json#/$defs/ProblemCode/enum',
    'http',
    'conditional',
    'when reporting the corresponding problem',
    `Return the registered ${problem} code and associated type URI`,
  );
}
for (const [member] of select('LEGACY')) {
  add(
    `legacy/${member}`,
    'conformance/gate/tests/fixtures/pre-rc6/stdlib.callables.json#reflect',
    'pre-rc6',
    'historical',
    'reflect was replaced by protocol discovery',
    member,
    'compatibility',
    '-',
    ['excluded', 'outside current specification'],
  );
}
for (const pack of ['core', 'issue', 'stdlib']) {
  const schema = `specs/generated/schema/${pack}.schema.json`;
  const condition =
    pack === 'core' ? 'when the representation is exchanged' : `when ${pack} is installed`;
  for (const [type, definition] of Object.entries(json(schema).$defs)) {
    const id = `schema/${pack}/${type}`;
    for (const [i, value] of (definition.enum ?? []).entries()) {
      add(
        `${id}/enum/${i}`,
        `${schema}#/$defs/${type}/enum/${i}`,
        pack,
        'conditional',
        condition,
        `${type} allows ${JSON.stringify(value)}`,
        'schema + wire',
      );
    }
    add(
      id,
      `${schema}#/$defs/${type}`,
      pack,
      'conditional',
      condition,
      definition.description || type,
      'schema + wire',
    );
    for (const [field, spec] of Object.entries(definition.properties ?? {})) {
      const required = definition.required?.includes(field) ? 'required' : 'if present';
      add(
        `${id}/${field}`,
        `${schema}#/$defs/${type}/properties/${field}`,
        pack,
        'conditional',
        condition,
        `${field} (${required}) ${JSON.stringify(spec)}`,
        'schema + wire',
      );
    }
  }
  if (pack === 'core') continue;
  requirements(pack, `specs/src/packages/${pack}/${pack}.lumen.md`);
  const file = `specs/generated/callables/${pack}.callables.json`;
  lines(`specs/generated/packages/${pack}.lumen`).forEach((line, i) => {
    if (line.trim() && !line.trim().startsWith('//'))
      add(
        `declaration/${pack}/${i + 1}`,
        `specs/generated/packages/${pack}.lumen:${i + 1}`,
        pack,
        'conditional',
        condition,
        line,
        'source + schema',
      );
  });
  json(file).callables.forEach((call, i) => {
    for (const [j, param] of (call.parameters ?? []).entries()) {
      add(
        `argument/${call.path}/${param.name}`,
        `${file}#/callables/${i}/parameters/${j}`,
        pack,
        'conditional',
        `when calling ${call.path}`,
        `${param.name} ${param.type} (${param.required ? 'required' : 'optional'}) ${param.about ?? ''}`,
      );
    }
    if (call.returns)
      add(
        `return/${call.path}`,
        `${file}#/callables/${i}/returns`,
        pack,
        'conditional',
        `on successful ${call.path}`,
        JSON.stringify(call.returns),
      );
    add(
      `call/${call.path}`,
      `${file}#/callables/${i}`,
      pack,
      'conditional',
      `if ${pack} operation installed`,
      `${call.operation} ${call.about ?? call.path}`,
    );
  });
}
// The pinned CI also runs structural tests and a reference liveness check.
// Enumerate these from the unmodified build without starting its service.
const tests = unique(read('.h/tests.txt').trim().split('\n'));
for (const test of tests) {
  const name = test.replace(/: test$/, '');
  const reference =
    name.includes('reference') ||
    name.includes('subject') ||
    name.includes('client') ||
    name.includes('base_url');
  const tier = name === 'tier1_gate';
  const source =
    name.includes('reference') || name.includes('base_url')
      ? 'conformance/reference/tests/liveness.rs'
      : name.includes('requirement') || name.includes('classification') || name.includes('named_test')
        ? 'conformance/gate/tests/requirements.rs'
        : name.includes('::')
          ? 'conformance/gate/src'
          : gate;
  const category = tier ? 'adapted' : reference ? 'reference or harness' : 'static or harness';
  add(
    `suite/${name}`,
    `${source}#${name}`,
    'suite',
    category,
    'CI test registration',
    name,
    'harness',
    '-',
    [tier ? 'adapted' : 'excluded', 'no provider evidence from suite status'],
  );
}
const baseline = json('conformance/kit-baseline.json');
assert.deepEqual(Object.keys(baseline).sort(), ['read-only', 'read-write']);
assert.deepEqual(
  results.kits.map((k) => k.profile),
  ['read-only', 'read-write'],
);
assert.deepEqual(
  results.rows.map((r) => r.case),
  unique(cases.map((c) => c.label)),
);
for (const [i, c] of cases.entries()) {
  const row = results.rows[i];
  assert(['pass', 'fail'].includes(row.verdict));
  assert.equal(row.verdict === 'fail', row.state === 'failed');
  assert(['candidate', 'failed', 'unverified', 'static'].includes(row.state));
  assert.equal(row.state === 'static', c.label === 'emittable problem codes');
  for (const claimed of unique(row.claimed ?? []))
    assert(derived.includes(claimed), `stale claim ${claimed}`);
  const kind = row.state === 'static' ? 'subject source' : `${c.client} HTTP`;
  const attachment = row.state === 'static' ? 'source check only' : `upstream ${c.variant} registration`;
  const profile = c.fixture;
  const prerequisite =
    row.gap === 'discovery' ? 'capability discovery failed before typed assertion' : row.gap;
  const gap =
    row.state === 'static'
      ? 'no provider request'
      : [prerequisite, profile === 'ordinary' ? undefined : results.fixtures[profile]]
          .filter(Boolean)
          .join('; ');
  const covered = row.verdict === 'pass' ? row.claimed.length : 0;
  if (row.state === 'candidate') assert(row.requests.length && results.identified[c.variant]);
  if (row.state === 'failed') assert(row.requests.length, `missing response for ${c.label}`);
  if (profile === 'bounded' && row.state === 'candidate') {
    assert.equal(c.variant, 'ordinary');
    assert(results.identified.ordinary);
  }
  if (row.state !== 'candidate') assert.deepEqual(row.witnessed, []);
  assert(Object.hasOwn(results.fixtures, profile));
  if (row.state === 'static') assert(!covered && !row.requests.length);
  add(
    `gate/${c.label}`,
    `${gate}:${c.line}`,
    profile,
    row.state === 'static' ? 'static' : 'probe',
    attachment,
    `${c.label} ${c.expression}`,
    kind,
    '-',
    [row.state, gap || 'no independent wire credit'],
  );
}
const kitDir = 'scripts/v02-provider-kit';
for (const kit of results.kits) {
  const expected = kit.profile === 'read-only' ? rowIds.map((id) => ({ id })) : obligations;
  assert(kit.requests.length);
  assert.equal(
    kit.eligible,
    results.identified[kit.profile === 'read-only' ? 'reader' : 'writer'] && kit.exit === 0,
  );
  assert.equal(typeof kit.exit, 'number');
  if (kit.eligible) assert(kit.rows.every((row) => !row.required || row.state === 'pass'));
  for (const result of kit.rows)
    assert(['pass', 'fail', 'harness-error', 'not-applicable', 'not-run'].includes(result.state));
  assert.deepEqual(
    kit.rows.map((r) => r.id),
    unique(expected.map((o) => o.id)),
  );
  for (const listed of unique(baseline[kit.profile]))
    assert(
      expected.some((o) => o.id === listed),
      `stale kit id ${listed}`,
    );
  for (const [i, { id, title, cites }] of expected.entries()) {
    if (kit.profile === 'read-only') assert(checks.has(id), `missing source for ${id}`);
    const locator =
      kit.profile === 'read-only'
        ? `${kitDir}/runner.mjs:${checks.get(id)}`
        : `${kitDir}/read-write/runner.mjs#obligations/${i}`;
    add(
      `kit/${kit.profile}/${id}`,
      locator,
      kit.profile,
      'probe',
      'upstream profile prerequisites apply',
      title ?? `Run ${id} and verify its observations against the pinned read-only contract`,
      'kit HTTP',
      `${baseline[kit.profile].includes(id) ? 'reference-listed' : 'additional'} ${JSON.stringify(cites ?? [])}`,
      [
        kit.rows[i].state === 'pass' && !kit.eligible ? 'uncredited' : kit.rows[i].state,
        kit.eligible ? 'needs assertion-level wire review' : 'scope discovery or profile failed',
      ],
    );
  }
}
function save(file, rows) {
  const data =
    rows.map((row) => row.map((v) => String(v).replace(/[\t\n\r]/g, ' ')).join('\t')).join('\n') + '\n';
  writeFileSync(`.h/${file}.tsv`, data);
}
save('matrix', inventory);
save('states', states);
console.log(
  `${generated.length} Core, ${ledger.size} ledger, ${backlog.size} TSV, ${rules.length} guarantees, ${routes.length} routes, ${derived.length} denominator, ${cases.length} cases, ${ids.size} total`,
);
