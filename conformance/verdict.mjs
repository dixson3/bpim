import { readFileSync } from 'node:fs';
import assert from 'node:assert/strict';

const results = JSON.parse(readFileSync('.h/results.json', 'utf8'));
const states = readFileSync('.h/states.tsv', 'utf8')
  .trimEnd()
  .split('\n')
  .slice(1)
  .map((line) => line.split('\t'));
const matrix = readFileSync('.h/matrix.tsv', 'utf8')
  .trimEnd()
  .split('\n')
  .slice(1)
  .map((line) => line.split('\t'));
assert.deepEqual(
  states.map((r) => r[0]),
  matrix.map((r) => r[0]),
);
const count = (values) =>
  Object.fromEntries(
    Object.entries(Object.groupBy(values, (x) => x)).map(([state, entries]) => [state, entries.length]),
  );
const attempted = results.rows.filter((row) => row.state !== 'static');
console.log('Gate registrations', count(results.rows.map((row) => row.state)));
console.log('Observed responses', count(attempted.flatMap((row) => row.requests)));
for (const kit of results.kits)
  console.log(kit.profile, kit.exit, count(kit.rows.map((row) => row.state)));
// Neither a returned set of rows nor a 2xx response proves a behavior by itself.
const pending = states.filter(
  ([, state]) => !['covered', 'excluded', 'static', 'adapted'].includes(state),
);
console.log('Unresolved inventory', pending.length, 'of', states.length);
if (
  pending.length ||
  attempted.some((r) => r.state !== 'candidate') ||
  results.kits.some((k) => !k.eligible)
) {
  console.error('Provider qualification failed. Inspect .h/results.json and .h/states.tsv');
  process.exitCode = 1;
}
