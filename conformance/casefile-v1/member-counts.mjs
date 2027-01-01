// Only public, synthetic installations enable this additional receipt stream.
// Consume the stopped process log locally. No unrecognized string can become
// part of a member observation, including an ordinary target or a principal.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const [first, suite, ...rest] = process.argv.slice(2);
const pins = JSON.parse(
  readFileSync(new URL("./members.json", import.meta.url)),
);
const known = new Set(pins.operations.map(({ name }) => name));
assert(
  ["offline", "cycles", "recovery", "registry", "transfer"].includes(suite),
);
const series = [first, ...rest].map((file) => {
  const hits = new Map();
  const raw = readFileSync(file, "utf8");
  for (const line of raw.split("\n")) {
    if (!line.startsWith("casefile-v1")) continue;
    const [tag, name, status, ...extra] = line.split("\t");
    assert(tag === "casefile-v1" && !extra.length && known.has(name));
    assert(status === "200" || status === "409");
    const entry = hits.get(name) ?? { name, accepted: 0, conflicts: 0 };
    if (status === "200") entry.accepted++;
    else entry.conflicts++;
    hits.set(name, entry);
  }
  assert(hits.size > 0);
  return [...hits.values()].sort((a, b) => a.name.localeCompare(b.name));
});
console.log("MEMBERS " + JSON.stringify({ suite, series }));
