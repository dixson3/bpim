// Receipt replay only. Run at the repo root on the tested implementation.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { lstatSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';

const [runs, core, override] = process.argv.slice(2);
assert(runs && core, 'Usage: node verify.mjs EXTENSION_RECEIPTS CORE_RECEIPTS [RECORD]');
const bytes = file => readFileSync(file);
const read = file => bytes(file).toString('utf8').trim();
const json = file => JSON.parse(read(file));
const hash = data => createHash('sha256').update(data).digest('hex');
const digest = file => {
  assert(lstatSync(file).isFile());
  return hash(bytes(file));
};
const git = (...args) => execFileSync('git', args, { encoding: 'utf8' }).trim();
const report = json(override || new URL('qualification.json', import.meta.url));
const source = report.source.commit;
const lines = file => read(file).split(String.fromCharCode(10));
const verifyInputs = file => {
  const rows = lines(file);
  assert.equal(rows.length, report.source.trackedFiles);
  assert.deepEqual(rows.map(row => row.slice(66)), git('ls-files', '-z').split('\0').filter(Boolean));
  for (const row of rows) assert.equal(digest(row.slice(66)), row.slice(0, 64));
  assert.equal(digest(file), report.source.trackedInputsSHA256);
};
assert.equal(git('rev-parse', 'HEAD'), source);
assert.equal(git('rev-parse', 'HEAD^{tree}'), report.source.tree);
assert.equal(git('status', '--porcelain', '-uno'), '');
assert.equal(read(join(runs, 'commit')), source);
assert.equal(read(join(runs, 'tree')), report.source.tree);
assert.equal(read(join(runs, 'status')), '0');
verifyInputs(join(runs, 'inputs'));
verifyInputs(join(core, 'inputs'));
assert.equal(digest('conformance/casefile-v1/audit.mjs'), report.source.offlineAuditSHA256);
assert.equal(digest(join(runs, 'exercise.sh')), report.invocations.extensions.operatorCommandDigest);
const hashList = rows => hash(JSON.stringify(rows));
const files = git('ls-files', '-z', '--', 'Cargo.toml', 'Cargo.lock', 'src', 'examples', 'tests',
  'scripts/postgres', 'conformance/consumer-v1', 'conformance/casefile-v1', 'docs/specs/casefile-v1.md',
  'docs/native-casefile.md', 'conformance/CASEFILE-REVIEW.md').split('\0').filter(Boolean).sort();
assert.equal(files.length, 205);
const inputDir = 'conformance/consumer-v1/inputs';
const inputs = readdirSync(inputDir).sort();
assert.equal(inputs.length, 13);
const pins = digest(join(runs, 'pins-before'));
assert.equal(pins, report.operatorProof.preflight);
const installs = new Set();
for (const mode of ['public', 'paired']) {
  const retained = suffix => join(runs, mode + '.' + suffix);
  const verified = report.extensions[mode];
  const gate = json(retained('json'));
  const paired = mode === 'paired';
  assert.equal(verified.source, source);
  assert.equal(verified.tree, report.source.tree);
  assert.equal(read(retained('rc')), '0');
  assert.equal(bytes(retained('err')).length, 0);
  for (const [file, sum] of Object.entries(verified.proof)) {
    assert.equal(digest(retained(file)), sum);
  }
  assert.equal(digest(retained('pins-after')), pins);
  assert.equal(gate.selection, mode);
  assert.equal(gate.qualified, paired);
  assert.equal(gate.disposition, paired ? 'qualified' : 'hold');
  assert.equal(gate.nativeGate.status, 'qualified');
  assert.equal(gate.draftComparison.externalCredit, 0);
  assert.equal(gate.coreCredit, 0);
  assert.deepEqual(gate.draftComparison.observations, paired ? {
    invocations: 5, integrityPassed: 5, admissionFailed: 5, originalExit: 1, downstream: 'not reached',
  } : null);
  const card = execFileSync(process.execPath, ['conformance/casefile-v1/audit.mjs'], {
    input: bytes(retained('json')),
  });
  assert(card.equals(bytes(retained('audit'))));
  assert.deepEqual(JSON.parse(card), verified.qualification);
  assert.deepEqual(verified.qualification, gate.audit);
  assert.equal(gate.audit.inconsistentCopiesRefused, 447);
  assert.equal(gate.audit.tests, 49);
  assert.equal(gate.caseLedger.cases.length, 65);
  assert.deepEqual(gate.caseLedger.missing, []);
  assert.equal(gate.tests.every(row => row.result === 'passed'), true);
  assert.equal(verified.caseLedger, hashList(gate.caseLedger));
  assert.equal(verified.receiptID, digest(retained('json')));
  assert.equal(verified.observations.qualified, paired);
  assert.equal(verified.totals.providerPasses, 130);
  assert.equal(verified.diagnosticsSHA256, hashList(verified.diagnosticProof));
  for (const [suite, observation] of Object.entries(verified.diagnosticProof)) {
    const original = join(retained('diag'), 'provider-' + suite);
    assert.equal(observation.receiptSHA256, digest(original));
    assert.equal(observation.namesSHA256, hashList([...gate.signals.casesRun[suite]].sort()));
    assert.equal(observation.fullSummary, paired || suite !== 'archive');
    assert.equal(observation.fullSummary, read(original).includes('test result: ok.'));
  }
  const binaries = {};
  const prefix = retained('bin');
  assert.deepEqual(readdirSync(prefix).sort(), Object.keys(verified.installedPrograms).sort());
  for (const [name, expected] of Object.entries(verified.installedPrograms)) {
    const file = join(prefix, name);
    assert.equal(digest(file), expected);
    const stat = lstatSync(file);
    const key = stat.dev + ':' + stat.ino;
    assert(!installs.has(key));
    installs.add(key);
    if (!name.endsWith('.crate')) binaries[name] = digest(file);
  }
  const pkg = join(prefix, 'bpim-0.1.0.crate');
  const member = name => execFileSync('tar', ['-xOf', pkg, 'bpim-0.1.0/' + name]);
  const vcs = JSON.parse(member('.cargo_vcs_info.json'));
  assert.equal(vcs.git.sha1, source);
  assert.equal(vcs.git.dirty ?? false, false);
  assert.equal(hash(member('Cargo.toml.orig')), digest('Cargo.toml'));
  assert.equal(hash(member('Cargo.lock')), digest('Cargo.lock'));
  const identity = {
    crate: hash(member('Cargo.toml')),
    source: hashList(files.map(x => [x, digest(x)])),
    fixtures: hashList(inputs.map(x => [x, digest(join(inputDir, x))])),
    lock: digest('Cargo.lock'),
    clientLock: digest('conformance/consumer-v1/Cargo.lock'),
    image: read(join(core, 'image.id')),
    bins: Object.fromEntries(['bpim', 'bpimd', 'bpim-contract-driver'].map(k => [k, binaries[k]])),
  };
  assert.deepEqual(gate.identities, identity);
  assert.equal(verified.installIdentitySHA256, hashList(identity));
}
assert.equal(installs.size, 8);
const pair = json(join(core, 'private-index.json'));
assert.equal(pair.source, source);
assert.equal(pair.tree, report.source.tree);
assert.equal(digest(join(core, 'private-index.json')), report.coreComparison.receiptDigest);
assert.equal(pair.upgrade.provider, source);
assert.equal(pair.upgrade.base, report.source.comparisonBase);
assert.equal(pair.upgrade.binarySHA256, digest(join(core, 'v5-build/debug/bpimd')));
assert.deepEqual(pair.upgrade.tested, report.upgrade.passed);
assert.equal(pair.upgrade.ignored, 0);
assert.deepEqual(pair.upgrade.contracts, report.upgrade.contractsPassed);
const verifyTable = table => {
  for (const [name, expected] of Object.entries(table)) {
    assert(!name.startsWith('/') && !name.includes('..'));
    assert.equal(digest(join(core, name)), expected);
  }
};
verifyTable(pair.digests);
for (const [index, key] of ['a', 'b'].entries()) {
  const proof = json(join(core, key + '.verified.json'));
  const run = report.core[index];
  assert.equal(proof.source, source);
  assert.equal(proof.installation, key);
  assert.equal(proof.qualificationExit, 0);
  assert.equal(proof.complete, true);
  assert.equal(proof.installedGate.passed, true);
  assert.equal(proof.installedGate.tests, 38);
  assert.equal(run.proof.receipt, digest(join(core, key + '.verified.json')));
  assert.equal(run.proof.fullLog, digest(join(core, key + '.log')));
  assert.deepEqual(run.binarySHA256, proof.native);
  assert.equal(run.crateSHA256, proof.packageSHA256);
  assert.deepEqual(run.selectorSupplements, proof.supplements);
  assert.deepEqual(proof.supplements.beforeRestart, [26, 18]);
  assert.deepEqual(proof.supplements.afterRestart, [3, 2]);
  assert(Object.values(proof.databaseChecks).every(Boolean));
  verifyTable(proof.hashes);
}
assert(Date.parse(report.core[0].cleanupEnd) <= Date.parse(report.core[1].start));
assert(Date.parse(report.extensions.public.completed) < Date.parse(report.extensions.paired.started));
assert.equal(report.result.nativeExtension, 'qualified');
assert.equal(report.result.upstreamCertification, 'unclaimed');
assert.equal(report.result.externalCredit, 0);
assert.equal(report.result.coreCreditFromExtension, 0);
assert.equal(report.result.extensionCreditFromCore, 0);
console.log('Verified installed public hold, paired native qualification, two Core regressions, and predecessor checks for ' + source);
