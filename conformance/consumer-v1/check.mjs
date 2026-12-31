import assert from "node:assert/strict";
import { mkdtempSync, rmSync, readFileSync, existsSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";
import { session } from "./session.mjs";

const [driver, inputs, parent] = process.argv.slice(2);
assert.ok(driver && inputs && parent, "check.mjs DRIVER INPUTS SCRATCH");
// The checksum list belongs to the checker, independent of the supplied input root.
const inventory = readFileSync(
  new URL("./inputs/SHA256SUMS", import.meta.url),
  "utf8",
)
  .trim()
  .split("\n");
assert.equal(inventory.length, 9);
for (const row of inventory) {
  const [pin, name] = row.split(/\s+/);
  assert.equal(hashFile(name), pin, name);
}
function hashFile(name) {
  return createHash("sha256")
    .update(readFileSync(resolve(inputs, name)))
    .digest("hex");
}
const scratch = mkdtempSync(resolve(parent, "consumer-v1-"));
const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
const digest = (packet) =>
  hash(
    JSON.stringify(packet, (_, value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? Object.fromEntries(
            Object.keys(value)
              .sort()
              .map((key) => [key, value[key]]),
          )
        : value,
    ),
  );
let current;
function start(env) {
  current = session(driver, inputs, env);
  return current.request;
}
async function incompatible(locator, mode, env) {
  const receipts = process.env.STORY_RECEIPTS;
  const offset = receipts && readFileSync(receipts).length;
  const call = start(env);
  await call("probe", {}, true);
  assert.equal(await call("open", { locator, mode }, true), "incompatible");
  await current.stop();
  if (receipts) {
    const routes = readFileSync(receipts)
      .subarray(offset)
      .toString()
      .trim()
      .split("\n")
      .filter(Boolean);
    if (env.STORY_REQUIRE_REVISION) assert.ok(routes.length > 0);
    for (const route of routes)
      assert.match(route, /^GET\t(?:\/|\/target|\/sys\/capabilities)\t200$/);
  }
}
async function story(retry, guarded = false) {
  const locator = resolve(
    scratch,
    guarded ? "guard" : retry ? "retry" : "work",
  );
  const mismatch = { STORY_REQUIRE_REVISION: "0".repeat(64) };
  await incompatible(locator, "create", mismatch);
  assert.equal(existsSync(locator), false);
  let call = start();
  const probe = await call("probe");
  assert.equal(probe.provider, "bpim.casefile");
  assert.equal(await call("open", {}, true, 1), "invalid_request");
  const opened = await call("open", {
    locator,
    mode: "create",
    lock_timeout_ms: 1000,
  });
  assert.equal(opened.read_only, false);
  assert.equal(opened.generation, 1);
  const registry = {};
  for (const [alias, file] of Object.entries({
    leaf: "momotron-original",
    a: "plan-a",
    b: "plan-b",
    checks: "review",
  })) {
    const path = resolve(inputs, file + ".edn");
    const sha256 = hash(readFileSync(path));
    const mounted = await call("mount", { alias, path, sha256 });
    assert.equal(mounted.alias, alias);
    assert.equal(mounted.source_sha256, sha256);
    registry[alias] = mounted.definition;
  }
  const mounts = (await call("mounts")).mounts;
  assert.deepEqual(
    mounts.map((m) => m.alias).sort(),
    Object.keys(registry).sort(),
  );
  for (const m of mounts) assert.deepEqual(m.definition, registry[m.alias]);
  assert.equal(new Set(mounts.map((m) => m.digest)).size, 4);
  const schema = await call("describe", {
    definition: registry.leaf,
    process: "task",
    element: "do",
  });
  assert.deepEqual(schema.accepts, {
    summary: { type: "string", required: true },
    artifacts: { type: "array", required: false },
  });
  await call("guard");
  const owner = await call("create_owner", {
    title: "A",
    dependent_title: "B",
  });
  if (guarded) {
    const enabled = await call("enable_guard", {
      owner: owner.owner,
      dependent: owner.dependent,
    });
    const guard = enabled.guard.id;
    assert.deepEqual(
      (await call("owner", { owner: owner.owner })).owner,
      owner.owner,
    );
    const sealed = await call("seal_guard", { guard, plan: owner.plan_pin });
    const request = sealed.state.request.id;
    const question = await call("request", { request });
    assert.deepEqual(question.pin, sealed.state.request);
    const answer = await call("answer", { guard, request, choice: "approve" });
    assert.ok(answer.state.decision);
    await current.stop();
    console.log("PASS guarded request and human decision");
    return;
  }
  const invocation = {
    owner: owner.owner,
    plan: owner.plan,
    definition: registry.leaf,
    process: "task",
    hook: "work",
    generation: 1,
    params: {},
  };
  await call("invoke", { ...invocation, plan: registry.b }, true);
  const { run } = await call("invoke", invocation);
  const caller = await call("caller", { run });
  for (const [key, value] of Object.entries(invocation))
    assert.deepEqual(caller[key], value, key);
  async function acquire() {
    const jobs = (await call("ready", { run })).occurrences;
    assert.equal(jobs.length, 1);
    const occurrence = jobs[0].occurrence;
    const actor = "worker";
    const { attempt, dispatch } = await call("claim", {
      run,
      occurrence,
      actor,
    });
    assert.equal(dispatch.run, run);
    return { run, occurrence, actor, attempt };
  }
  let lease = await acquire();
  const submit = (packet) => ({
    ...lease,
    ...packet,
    result_digest: digest(packet),
  });
  const failure = { kind: "fail", reason: "synthetic ordinary failure" };
  if (retry) {
    const failed = await call("submit", submit(failure));
    assert.equal(failed.ack.reason, failure.reason);
    const interim = await call("outcome", { run });
    assert.equal(interim.terminal, false);
    assert.equal(interim.attempts[0].reason, failure.reason);
    lease = await acquire();
    assert.notEqual(lease.attempt, failed.ack.attempt);
  }
  const outputs = {
    summary: "Accepted public sample",
    artifacts: ["note.txt"],
  };
  const packet = {
    kind: "complete",
    outputs,
    result: { fixture: "acceptance", artifact_sha256: hashFile("note.txt") },
  };
  const command = submit(packet);
  const before = await call("cursor");
  await call("submit", { ...command, result_digest: "bad" }, true);
  await call("submit", submit({ ...packet, outputs: null }), true);
  await call("submit", submit({ ...packet, outputs: { summary: 42 } }), true);
  assert.deepEqual(await call("cursor"), before);
  const pid = current.pid;
  await current.loseReply("submit", command);
  await incompatible(locator, "live", mismatch);
  await incompatible(locator, "live", { BPIM_BASE_URL: "http://127.0.0.1:1" });
  call = start();
  assert.notEqual(current.pid, pid);
  await call("probe");
  const reopened = await call("open", { mode: "live", locator });
  assert.deepEqual(reopened.store, opened.store);
  const observed = await call("outcome", { run });
  assert.equal(observed.success, true);
  assert.equal(observed.attempts.length, retry ? 2 : 1);
  const entry = observed.evidence.at(-1);
  assert.deepEqual(entry.result, packet.result);
  assert.deepEqual(entry.submitted_outputs, outputs);
  assert.deepEqual(entry.outputs, { summary: outputs.summary });
  assert.deepEqual(entry.typed_result.outputs, outputs);
  assert.deepEqual(entry.typed_result.producer, entry.producer);
  assert.equal(entry.producer.digest, schema.digest);
  const projected = observed.outputs.summary;
  assert.equal(projected.value, outputs.summary);
  assert.deepEqual(projected.attempt, entry.attempt_pin);
  assert.deepEqual(projected.submission, entry.record);
  assert.deepEqual(projected.producer, entry.producer);
  assert.equal(projected.digest, entry.digest);
  assert.equal(digest(entry.submission), entry.digest);
  assert.deepEqual(JSON.parse(entry.submission.evidence.report), packet);
  assert.deepEqual(entry.producer.definition, caller.observed.definition);
  assert.deepEqual(entry.producer.plan_pin, caller.observed.plan_pin);
  assert.deepEqual(entry.typed_result.attempt, entry.attempt_pin);
  assert.equal(entry.ack.result_digest, command.result_digest);
  assert.equal(entry.attempt, lease.attempt);
  assert.equal(entry.producer.run, run);
  const marker = await call("cursor");
  assert.notDeepEqual(marker, before);
  assert.equal(entry.typed_result.digest, entry.producer.digest);
  assert.deepEqual(entry.ack.run, run);
  assert.equal(entry.ack.kind, packet.kind);
  assert.equal(entry.ack.occurrence, lease.occurrence);
  const repeated = await call("submit", command);
  assert.equal(repeated.replayed, true);
  for (const [key, value] of Object.entries(entry.ack))
    assert.deepEqual(repeated.ack[key], value, key);
  assert.equal(repeated.ack.result_digest, entry.ack.result_digest);
  assert.deepEqual(repeated.ack.submission, entry.record);
  assert.deepEqual((await call("submit", command)).ack, repeated.ack);
  await call(
    "submit",
    submit({ ...packet, result: { fixture: "changed" } }),
    true,
  );
  assert.deepEqual(await call("cursor"), marker);
  assert.deepEqual(await call("outcome", { run }), observed);
  const inspection = await call("inspect");
  assert.deepEqual(inspection.store, opened.store);
  const path = locator + ".export";
  await call("export", { path });
  const exported = JSON.parse(readFileSync(path));
  assert.deepEqual(exported.document.heads, inspection.heads);
  assert.deepEqual(exported.anchor.cursor, inspection.cursor);
  await current.stop();
  console.log(
    "PASS",
    guarded ? "guard" : retry ? "retry" : "work",
    probe.backend_version,
    probe.source_revision,
  );
}
try {
  const timed = session(driver, inputs, {}, 250);
  process.kill(timed.pid, "SIGSTOP");
  await assert.rejects(timed.request("probe"), /driver deadline/);
  const eof = start();
  await eof("probe");
  await current.stop(false);
  await story(false);
  await story(true);
  await story(false, true);
} finally {
  current?.kill();
  rmSync(scratch, { recursive: true, force: true });
}
