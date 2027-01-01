import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { isDeepStrictEqual as same } from "node:util";

export function saveControl(dir, tag, data) {
  writeFileSync(resolve(dir, tag + ".control"), JSON.stringify(data), {
    mode: 0o600,
    flag: "wx",
  });
}

// Each detector owns one refusal or one durable relation. Do not catch
// assertion exceptions here: a missing endpoint is a broken control.
const checks = [
  {
    test: (w) =>
      w.admission === "incompatible" &&
      w.manifest.members.some(
        (item) => item.name === "complete" && typeof item.rev === "string",
      ),
    change: (w) => {
      w.manifest.members = w.manifest.members.filter(
        (item) => item.name !== "complete",
      );
    },
  },
  {
    test: (w) =>
      w.missingResponse === "provider_error" &&
      w.invalidResponse === "provider_error" &&
      same(w.before, w.afterInvalid),
    change: (w) => {
      w.missingResponse = structuredClone(w.replay.ack);
    },
  },
  {
    test: (w) =>
      w.projection.digest === w.entry.digest &&
      same(w.projection.producer, w.entry.producer) &&
      same(w.projection.attempt, w.entry.attempt_pin) &&
      same(w.projection.submission, w.entry.record),
    change: (w) => {
      w.projection.producer.run = w.entry.producer.invocation;
    },
  },
  {
    test: (w) =>
      w.pid !== w.successor &&
      w.replay.replayed === true &&
      same(w.replay.ack.submission, w.entry.record) &&
      same(w.first, w.second) &&
      w.history.attempts.length === 1 &&
      w.history.evidence.length === 1,
    change: (w) => {
      w.history.attempts.push(structuredClone(w.history.attempts[0]));
    },
  },
  {
    test: (w) =>
      w.conflict === "conflict" &&
      same(w.second, w.unchanged) &&
      same(w.latest.evidence.at(-1).ack, w.entry.ack),
    change: (w) => {
      w.latest.evidence[0].ack.result_digest = w.entry.digest;
    },
  },
];

export function workChecks(w) {
  assert.deepEqual(w.history.evidence[0], w.entry);
  assert.deepEqual(w.latest, w.history);
  assert.equal(w.entry.ack.result_digest, w.replay.ack.result_digest);
  assert.equal(w.entry.ack.result_digest, w.history.attempts[0].result_digest);
  assert.equal(w.entry.attempt, w.history.attempts[0].attempt);
  assert.equal(w.entry.ack.occurrence, w.history.attempts[0].occurrence);
  assert.deepEqual(w.projection.value, w.entry.outputs.summary);
  assert.deepEqual(w.history.outputs.summary, w.projection);
  assert.equal(w.history.success, true);
  assert.equal(w.history.attempts[0].kind, "complete");
  assert.notEqual(w.entry.producer.run, w.entry.producer.invocation);
  assert.notEqual(w.entry.digest, w.entry.ack.result_digest);
  assert.equal(w.history.terminal, true);
  assert.deepEqual(w.entry.typed_result.producer, w.entry.producer);
  assert.deepEqual(w.entry.typed_result.attempt, w.entry.attempt_pin);
  assert.equal(w.replay.ack.run, w.entry.producer.run);
  assert.deepEqual(w.latest.evidence[0].record, w.entry.record);
  const hits = [];
  function diagnose(sample) {
    return checks.flatMap(({ test }, index) => (test(sample) ? [] : [index]));
  }
  for (const [index, rule] of checks.entries()) {
    assert.deepEqual(diagnose(w), []);
    const copy = structuredClone(w);
    rule.change(copy);
    assert.deepEqual(diagnose(copy), [index]);
    hits.push(index);
  }
  return hits;
}

// The public controls identify cases by the operation and the relations that
// must survive. Resolve external identifiers only in memory at the boundary.
const targets = [
  [/capabil/, /capabil/, 1],
  [/accept.*malformed|malformed.*accept/, /missing/, 3],
  [/wrong.*projection/, /projection/, 6],
  [/duplic|replay|twice/, /replay|retry|ack/, 7],
  [/changed|conflict/, /conflict|change/, 8],
  [
    /decision|request/,
    /close|generation|cycle|decision|approval|review|history|hook|guard/,
    9,
  ],
  [/stale/, /stale|prior/, 10],
  [/approval/, /approval|human/, 11],
  [/hook/, /review|hook|audit/, 12],
  [/fail/, /fail|exhaust/, 13],
  [
    /missing.*evidence/,
    /close|generation|cycle|decision|approval|review|history|hook|guard/,
    9,
  ],
  [/offline/, /offline/, 14],
];

export function verifyCoverage(hits, oracle) {
  assert.deepEqual(
    [...new Set(hits)].sort((a, b) => a - b),
    targets.map((_, i) => i),
  );
  if (!oracle) return;
  const probes = Object.entries(oracle.checker_fault_probes);
  assert.equal(probes.length, targets.length);
  const used = new Set();
  for (const [index, [fault, area, slot]] of targets.entries()) {
    const table = index === 0 ? oracle.admission : oracle.cases;
    const key = Object.keys(table)[slot];
    assert.ok(Object.hasOwn(table, key) && area.test(key));
    const matches = probes.filter(
      ([name, target]) => fault.test(name) && target === key,
    );
    assert.equal(matches.length, 1);
    assert.ok(hits.includes(index));
    used.add(matches[0][0]);
  }
  assert.equal(used.size, targets.length);
}
