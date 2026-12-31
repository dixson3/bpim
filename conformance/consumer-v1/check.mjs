import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { resolve } from "node:path";
import { randomUUID } from "node:crypto";
const scratch = mkdtempSync(resolve("target", "consumer-v1-"));
process.on("exit", () => rmSync(scratch, { recursive: true, force: true }));
let proc = spawn("target/debug/bpim-contract-driver", [], {
  stdio: ["pipe", "pipe", "inherit"],
});
let lines = createInterface({ input: proc.stdout })[Symbol.asyncIterator]();
let id = 0;
async function call(op, args = {}) {
  proc.stdin.write(JSON.stringify({ version: 1, op, id: ++id, args }) + "\n");
  let m = JSON.parse((await lines.next()).value);
  assert.equal(m.version, 1);
  assert.equal(m.id, id);
  console.log(op, m.ok ? Object.keys(m.result).join(",") : m.error.code);
  if (!m.ok) process.exit(1);
  return m.result;
}
await call("probe");
let root = resolve(scratch, randomUUID());
await call("open", { locator: root, mode: "create", lock_timeout_ms: 1000 });
let registry = {};
for (let [alias, file] of Object.entries({
  leaf: "momotron-original",
  a: "plan-a",
  b: "plan-b",
  checks: "review",
})) {
  registry[alias] = (
    await call("mount", {
      alias,
      path: resolve(process.env.STORY_INPUTS, file + ".edn"),
    })
  ).definition;
}
await call("describe", {
  definition: registry.leaf,
  process: "task",
  element: "do",
});
let owner = await call("create_owner", { title: "A", dependent_title: "B" });
let run = (
  await call("invoke", {
    owner: owner.owner,
    plan: owner.plan,
    definition: registry.leaf,
    process: "task",
    hook: "work",
    generation: 1,
    params: {},
  })
).run;
let ready = await call("ready", { run });
let lease = await call("claim", {
  run,
  occurrence: ready.occurrences[0].occurrence,
  actor: "worker",
});
let outputs = { summary: "Accepted public sample", artifacts: ["note.txt"] };
let result = { fixture: "acceptance" };
let packet = { kind: "complete", outputs, result };
let { createHash } = await import("node:crypto");
let hex = createHash("sha256")
  .update(
    JSON.stringify(packet, (k, v) =>
      v && typeof v === "object" && !Array.isArray(v)
        ? Object.fromEntries(
            Object.keys(v)
              .sort()
              .map((n) => [n, v[n]]),
          )
        : v,
    ),
  )
  .digest("hex");
let cmd = {
  run,
  occurrence: lease.occurrence,
  actor: "worker",
  attempt: lease.attempt,
  kind: "complete",
  result_digest: hex,
  outputs,
  result,
};
const initial = await call("submit", cmd);
assert.equal(initial.ack.result_digest, hex);
const outcome = await call("outcome", { run });
assert.equal(outcome.attempts.length, 1);
assert.equal(outcome.attempts[0].result_digest, hex);
const marker = await call("cursor");
const repeated = await call("submit", cmd);
assert.equal(repeated.replayed, true);
assert.deepEqual(initial.ack, repeated.ack);
assert.deepEqual(marker, await call("cursor"));
await call("close");
assert.equal((await lines.next()).done, true);
