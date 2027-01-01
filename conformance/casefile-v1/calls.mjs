// A settled HTTP operation, a state observation and a provider assertion are
// different evidence. The suite identities below name actual service lifetimes.
import assert from "node:assert/strict";
import { verifiedCode } from "./generation.mjs";
import { readFileSync } from "node:fs";

const pins = JSON.parse(
  readFileSync(new URL("./members.json", import.meta.url)),
);
const members = new Set(pins.operations.map((x) => x.name));
const stages = () => ["registry", "transfer", "offline", "cycles", "recovery"];

export function collect(root, mode) {
  const checks = readFileSync(root + "/transfer", "utf8")
    .split("\n")
    .filter((line) => line.startsWith("PASS "));
  assert.deepEqual(checks, [
    "PASS checked origin",
    "PASS installed repair, wrong backup, application role, intact retry",
    "PASS operator inspection, changed digest refusal and readback",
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
        assert.deepEqual(Object.keys(item), [
          "name",
          "accepted",
          "conflicts",
          "observed",
        ]);
        assert(Array.isArray(item.observed) && item.observed.length > 0);
        const tagged = new Set();
        let accepted = 0,
          conflicts = 0;
        for (const fact of item.observed) {
          assert.deepEqual(Object.keys(fact), [
            "slot",
            "effect",
            "code",
            "status",
            "count",
          ]);
          assert(
            [
              "owner",
              "worker",
              "reviewer",
              "submitter",
              "second",
              "public",
              "other",
            ].includes(fact.slot),
          );
          assert.equal(fact.slot === "public", item.name === "reflect");
          assert(Number.isSafeInteger(fact.count) && fact.count > 0);
          const k = JSON.stringify([fact.slot, fact.effect, fact.code]);
          assert(!tagged.has(k));
          tagged.add(k);
          if (fact.status === 200) {
            assert(["read", "registry", "receipt"].includes(fact.effect));
            assert.equal(fact.code, null);
            accepted += fact.count;
          } else {
            assert.equal(fact.status, 409);
            assert(["guard", "conflict"].includes(fact.effect));
            assert(verifiedCode(item.name, fact.code));
            assert.equal(
              fact.code === "request-conflict",
              fact.effect === "conflict",
            );
            conflicts += fact.count;
          }
        }
        assert.equal(accepted, item.accepted);
        assert.equal(conflicts, item.conflicts);
        assert(members.has(item.name));
        for (const n of [item.accepted, item.conflicts])
          assert(Number.isSafeInteger(n) && n >= 0);
        assert(item.accepted + item.conflicts > 0);
      }
    }
  }
  const [first, again] = facts.registry;
  const count = (stage, name) => stage.find((item) => item.name === name);
  const primary = count(first, "provision");
  assert(primary);
  assert.equal(primary.accepted, 2);
  assert.equal(primary.conflicts, 1);
  assert(primary.observed.every((x) => x.slot === "owner"));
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
  // The installed Rust driver and the raw probe each exercise the same stale
  // destination. A count from a different guard or role cannot satisfy this.
  for (const [name, code] of [
    ["status", "archive-integrity"],
    ["activate", "restore-integrity"],
  ]) {
    const observed = count(destination, name)?.observed ?? [];
    assert(
      observed.some(
        (x) =>
          x.code === code &&
          x.status === 409 &&
          x.effect === "guard" &&
          x.slot === "owner" &&
          x.count >= 2,
      ),
      name,
    );
  }
  assert.equal(count(retired, "retire")?.accepted, 2);
  assert(count(destination, "restore-status")?.accepted > 0);
  assert(count(retired, "restore-status")?.accepted >= 2);
  assert(count(destination, "history")?.accepted > 0);
  // The restored owner also exercises the source-only request against a stale case.
  assert.equal(count(destination, "retire")?.accepted, 0);
  assert.equal(count(destination, "retire")?.conflicts, 1);
  assert(!count(retired, "activate"));
  // Refusals alone cannot establish a positive installed dispatch. Explicit
  // scope and effect obligations remain independent of this minimum.
  for (const name of members) {
    assert(
      byMember(facts, name).some((hit) => hit.http200 > 0),
      name,
    );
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
              observed: call.observed,
            },
          ]
        : [];
    }),
  );
}
