// A settled HTTP operation, a state observation and a provider assertion are
// different evidence. The suite identities below name actual service lifetimes.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const pins = JSON.parse(
  readFileSync(new URL("./members.json", import.meta.url)),
);
const members = new Set(pins.operations.map((x) => x.name));
const stages = (mode) =>
  mode === "focus"
    ? ["registry", "transfer"]
    : ["registry", "transfer", "offline", "cycles", "recovery"];

export function collect(root, mode) {
  const checks = readFileSync(root + "/transfer", "utf8")
    .split("\n")
    .filter((line) => line.startsWith("PASS "));
  assert.deepEqual(checks, [
    "PASS checked origin",
    "PASS transfer and independent verification",
    "PASS checked activate",
    "PASS checked retire",
  ]);
  return Object.fromEntries(
    stages(mode).map((suite) => {
      const file =
        { registry: "registry-http", transfer: "transfer-http" }[suite] ??
        "consumer-" + suite;
      const lines = readFileSync(root + "/" + file, "utf8")
        .split("\n")
        .filter((line) => line.startsWith("MEMBERS "));
      assert.equal(lines.length, 1);
      const data = JSON.parse(lines[0].slice("MEMBERS ".length));
      assert.equal(data.suite, suite);
      return [suite, data.series];
    }),
  );
}

export function validateCalls(facts, mode) {
  assert.deepEqual(Object.keys(facts), stages(mode));
  for (const [suite, series] of Object.entries(facts)) {
    assert.equal(series.length, { registry: 2, transfer: 3 }[suite] ?? 1);
    for (const stage of series) {
      assert(Array.isArray(stage) && stage.length > 0);
      assert.equal(new Set(stage.map((x) => x.name)).size, stage.length);
      for (const item of stage) {
        assert.deepEqual(Object.keys(item), ["name", "accepted", "conflicts"]);
        assert(members.has(item.name));
        for (const n of [item.accepted, item.conflicts])
          assert(Number.isSafeInteger(n) && n >= 0);
        assert(item.accepted + item.conflicts > 0);
      }
    }
  }
  const [first, again] = facts.registry;
  const count = (stage, name) => stage.find((item) => item.name === name);
  assert.deepEqual(count(first, "provision"), {
    name: "provision",
    accepted: 2,
    conflicts: 1,
  });
  for (const name of ["reflect", "open", "list", "provision"])
    assert(count(again, name)?.accepted > 0, name);
  const [source, destination, retired] = facts.transfer;
  for (const name of [
    "authorize-run",
    "cancel-handoff",
    "candidates",
    "claim",
    "close",
    "create-occurrence",
    "enroll",
    "expire",
    "export",
    "grant-worker",
    "guard-state",
    "handoff",
    "heartbeat",
    "history",
    "list",
    "provision",
    "put-revision",
    "redeem",
    "register-blob",
    "release",
    "revoke-run",
    "seal",
    "show",
    "status",
    "tombstone",
    "verify",
  ]) {
    assert(count(source, name)?.accepted > 0, name);
  }
  for (const name of ["expire", "put-revision", "register-blob", "tombstone"]) {
    assert(count(source, name)?.conflicts > 0, name);
  }
  assert.equal(count(destination, "activate")?.accepted, 2);
  assert.equal(count(retired, "retire")?.accepted, 2);
  assert(count(destination, "restore-status")?.accepted > 0);
  assert(count(retired, "restore-status")?.accepted >= 2);
  assert(count(destination, "history")?.accepted > 0);
  assert(!count(destination, "retire") && !count(retired, "activate"));
  if (mode === "focus") return;
  // Refusals alone cannot establish a positive installed dispatch. Explicit
  // scope and effect obligations remain independent of this minimum.
  for (const name of members) {
    assert(byMember(facts, name).some((hit) => hit.http200 > 0), name);
  }
  // The consumer checks returned facts separately. Require actual public
  // workflow dispatch on each fresh service, even if its text summary survived.
  for (const suite of ["offline", "cycles", "recovery"]) {
    for (const member of ["claim", "complete"])
      assert(count(facts[suite][0], member)?.accepted > 0, member);
  }
}

export function byMember(facts, name) {
  return Object.entries(facts).flatMap(([suite, series]) =>
    series.flatMap((stage, index) => {
      const call = stage.find((entry) => entry.name === name);
      return call
        ? [
            {
              suite,
              installation: index + 1,
              http200: call.accepted,
              http409: call.conflicts,
            },
          ]
        : [];
    }),
  );
}
