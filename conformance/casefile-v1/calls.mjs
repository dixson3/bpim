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
    ? ["registry"]
    : ["registry", "offline", "cycles", "recovery"];

export function collect(root, mode) {
  return Object.fromEntries(
    stages(mode).map((suite) => {
      const file = suite === "registry" ? "registry-http" : "consumer-" + suite;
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
    assert.equal(series.length, suite === "registry" ? 2 : 1);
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
  if (mode === "focus") return;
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
