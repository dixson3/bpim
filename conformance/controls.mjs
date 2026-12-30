import assert from 'node:assert/strict';
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';

const read = (file) => readFileSync(file, 'utf8');
const results = JSON.parse(read('.h/results.json'));
const temp = mkdtempSync('.h/tmp/control-');
function rejected(name, command, args, pattern) {
  const attempt = spawnSync(command, args, { encoding: 'utf8' });
  assert(!attempt.signal && !attempt.error && attempt.status > 0, name);
  assert.match(attempt.stdout + attempt.stderr, pattern, name);
  console.log(`rejected ${name}`);
}
try {
  const input = read('conformance/inputs.sha256').trimEnd().split('\n');
  const sample = input.find((line) => line.endsWith('/conformance/requirements.tsv'));
  assert(sample);
  for (const [name, lines] of [
    ['missing input', input.filter((line) => line !== sample)],
    ['duplicate input', [...input, sample]],
    ['changed input', input.map((line) => (line === sample ? '0'.repeat(64) + line.slice(64) : line))],
  ]) {
    writeFileSync(`${temp}/inputs`, lines.join('\n') + '\n');
    rejected(name, 'cmp', ['conformance/inputs.sha256', `${temp}/inputs`], /differ|EOF/);
  }
  const altered = structuredClone(results);
  const reject = (name) => {
    writeFileSync(`${temp}/results.json`, JSON.stringify(altered));
    rejected(
      name,
      process.execPath,
      ['conformance/inventory.mjs', `${temp}/results.json`],
      /AssertionError/,
    );
  };
  altered.rows.pop();
  reject('missing registration');
  altered.rows.push(altered.rows[0]);
  reject('duplicate registration');
  altered.rows.pop();
  altered.rows.push(results.rows.at(-1));
  const sourceOnly = altered.rows.findIndex((row) => row.state === 'static');
  assert(sourceOnly >= 0);
  altered.rows[sourceOnly].case = 'renamed source-only registration';
  reject('changed zero-credit registration');
  altered.rows[sourceOnly] = { ...results.rows[sourceOnly], state: 'candidate' };
  reject('source-only registration promoted to wire evidence');
  altered.rows = results.rows;
  altered.denominator[0].cases = [results.rows[sourceOnly].case];
  reject('unobserved operation claim');
  altered.denominator = results.denominator;
  altered.kits[0].eligible = !results.kits[0].eligible;
  reject('profile eligibility mismatch');
  altered.kits[0].eligible = results.kits[0].eligible;
  altered.kits[0].rows.pop();
  reject('missing kit result');
  altered.kits[0].rows.push(altered.kits[0].rows[0]);
  reject('duplicate kit result');
  altered.kits[0].rows.at(-1).id = 'new-id';
  reject('changed kit result');
  for (const file of ['.h/tests.txt', '.h/cases.json']) {
    const expected = read('conformance/adapter.sha256')
      .split('\n')
      .find((line) => line.endsWith(`  ${file}`));
    assert(expected);
    const bytes = readFileSync(file);
    const digest = (buf) => createHash('sha256').update(buf).digest('hex');
    assert.equal(digest(bytes), expected.slice(0, 64));
    assert.notEqual(digest(bytes.subarray(1)), expected.slice(0, 64));
  }
  assert.equal(results.controls.length, 2);
  for (const control of results.controls) {
    assert.equal(control.attempts, results.rows.length);
    assert.equal(control.wirePasses, 0);
    assert(control.kitExits.every((code) => code !== 0));
  }
  console.log('Both live negative controls denied provider credit.');
} finally {
  rmSync(temp, { recursive: true });
}
