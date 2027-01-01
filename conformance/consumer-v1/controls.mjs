import assert from "node:assert/strict";
import { resolve } from "node:path";
import { digest, mountStory, launch } from "./work.mjs";
import { session } from "./session.mjs";

const accepts = "accepts-schema";
const projects = "summary-projection";
const required = {
  summary: { type: "string", required: true },
  artifacts: { type: "array", required: false },
};

function validateSchema(schema) {
  assert.deepEqual(schema.accepts, schema.provenance.nodes.do.accepts ?? null);
  if (schema.accepts === null) return "missing accepts declaration at do";
  assert.deepEqual(schema.accepts, required);
  return null;
}

function validateProjection(outcome, entry, schema, summary) {
  const outputs = outcome.outputs;
  assert.equal(typeof outputs, "object");
  const declarations = schema.provenance.nodes.done.outputs;
  if (!Object.hasOwn(outputs, "summary")) {
    assert.deepEqual(outputs, {});
    assert.deepEqual(entry.outputs, {});
    assert.deepEqual(declarations, {});
    return "missing summary projection at done";
  }
  assert.deepEqual(declarations, { summary: { type: "string", from: "do" } });
  assert.deepEqual(entry.outputs, { summary });
  assert.deepEqual(Object.keys(outputs), ["summary"]);
  const field = outputs.summary;
  assert.equal(field.value, summary);
  assert.deepEqual(field.producer, entry.producer);
  assert.deepEqual(field.attempt, entry.attempt_pin);
  assert.deepEqual(field.submission, entry.record);
  assert.equal(field.digest, entry.digest);
  return null;
}

async function refusalChecks(call, inputs, edition, profile) {
  const path = resolve(inputs, edition.file);
  const before = await call("cursor");
  const args = { alias: "leaf", path, sha256: edition.sha256 };
  assert.equal(
    await call("mount", { ...args, sha256: "0".repeat(64) }, true),
    "wrong_pin",
  );
  const incompatible = structuredClone(profile);
  assert.ok(incompatible.features.pop());
  assert.equal(
    await call("mount", { ...args, profile: incompatible }, true),
    "incompatible",
  );
  assert.deepEqual((await call("mounts")).mounts, []);
  assert.deepEqual(await call("cursor"), before);
}

// Expected verdicts are consulted only after all observations and invariants.
export async function observeDeclaration(
  { driver, inputs, scratch, story },
  edition,
  probe,
) {
  const peer = session(driver, inputs);
  const call = peer.request;
  try {
    await call("probe");
    const locator = resolve(scratch, `declaration-${probe}-${edition.sha256}`);
    const opened = await call("open", {
      locator,
      mode: "create",
      lock_timeout_ms: 1000,
    });
    await refusalChecks(call, inputs, edition, opened.profile);
    const { registry, schema, mounts } = await mountStory(
      call,
      inputs,
      edition,
      opened.profile,
      story,
    );
    const leaf = mounts.find((m) => m.alias === "leaf");
    const before = await call("cursor");
    const stale =
      registry.leaf.split("@")[0] + "@00000000-0000-0000-0000-000000000000";
    const refused = await call(
      "describe",
      { definition: stale, process: "task", element: "do" },
      true,
    );
    assert.equal(refused, "not_found");
    assert.deepEqual(await call("cursor"), before);
    assert.equal(schema.role, story?.role ?? "agents/worker.md");
    assert.deepEqual(schema.provenance.nodes.do.executor, {
      kind: "agent",
      role: schema.role,
    });
    const owner = await call(
      "create_owner",
      story?.owner ?? {
        title: "A",
        dependent_title: "B",
      },
    );
    const { run, caller, acquire } = await launch(
      call,
      owner,
      registry,
      story?.names,
    );
    const lease = await acquire();
    assert.ok(lease.attempt);
    const facts = {
      probe,
      source_sha256: leaf.source_sha256,
      source_id: leaf.source_id,
      digest: leaf.digest,
      claimed: true,
    };
    if (probe === accepts)
      return { ...facts, diagnostic: validateSchema(schema) };
    const packet = story?.valid ?? {
      kind: "complete",
      outputs: { summary: "Declaration result", artifacts: ["note.txt"] },
      result: { fixture: "public" },
    };
    const command = { ...lease, ...packet, result_digest: digest(packet) };
    if (probe === "missing-evidence") {
      const marker = await call("cursor");
      const code = await call(
        "submit",
        { ...command, include_result: false },
        true,
      );
      assert.equal(code, "stale-dispatch");
      assert.deepEqual(await call("cursor"), marker);
      const pending = await call("outcome", { run });
      assert.equal(pending.success, false);
      assert.deepEqual(pending.attempts, []);
      assert.deepEqual(pending.evidence, []);
      return { ...facts, refusal: code, unchanged: true };
    }
    assert.equal(probe, projects);
    const reply = await call("submit", command);
    const outcome = await call("outcome", { run });
    assert.equal(outcome.success, true);
    assert.equal(outcome.terminal, true);
    assert.equal(outcome.attempts.length, 1);
    assert.equal(outcome.evidence.length, 1);
    const entry = outcome.evidence[0];
    assert.deepEqual(entry.record, reply.ack.submission);
    assert.deepEqual(outcome.attempts, [entry.ack]);
    assert.equal(entry.ack.occurrence, lease.occurrence);
    assert.equal(entry.ack.attempt, lease.attempt);
    assert.equal(entry.ack.run, run);
    assert.equal(entry.ack.result_digest, command.result_digest);
    assert.deepEqual(entry.typed_result.outputs, packet.outputs);
    assert.deepEqual(entry.typed_result.producer, entry.producer);
    assert.deepEqual(entry.typed_result.attempt, entry.attempt_pin);
    assert.equal(entry.attempt_pin.id, lease.attempt);
    assert.deepEqual(entry.result, packet.result);
    assert.deepEqual(entry.submitted_outputs, packet.outputs);
    assert.equal(entry.typed_result.digest, leaf.digest);
    assert.equal(entry.producer.digest, leaf.digest);
    assert.equal(entry.producer.run, run);
    assert.deepEqual(entry.producer.definition, caller.observed.definition);
    assert.deepEqual(entry.producer.plan_pin, caller.observed.plan_pin);
    assert.equal(digest(entry.submission), entry.digest);
    assert.deepEqual(JSON.parse(entry.submission.evidence.report), packet);
    return {
      ...facts,
      retained: true,
      diagnostic: validateProjection(
        outcome,
        entry,
        schema,
        packet.outputs.summary,
      ),
    };
  } finally {
    try {
      await peer.stop();
    } finally {
      peer.kill();
    }
  }
}

export async function runControls(options) {
  const reports = [];
  const labels = ["neither", "no-accepts", "no-projection", "original"];
  assert.deepEqual(Object.keys(options.editions).sort(), labels);
  for (const [variant, edition] of Object.entries(options.editions)) {
    for (const probe of [accepts, projects]) {
      const facts = await observeDeclaration(options, edition, probe);
      const verdict = facts.diagnostic === null ? "pass" : "fail";
      const report = { version: 1, variant, ...facts, verdict };
      console.log(JSON.stringify(report));
      assert.equal(verdict, edition[probe], `${variant} ${probe}`);
      reports.push(report);
    }
  }
  assert.equal(reports.length, 8);
  for (const [variant, edition] of Object.entries(options.editions)) {
    const rows = reports.filter((row) => row.variant === variant);
    assert.equal(rows.length, 2);
    assert.equal(rows[0].digest, rows[1].digest);
    assert.equal(rows[0].source_sha256, edition.sha256);
  }
  assert.equal(new Set(reports.map((r) => r.digest)).size, 4);
  const missing = await observeDeclaration(
    options,
    options.editions.original,
    "missing-evidence",
  );
  console.log(JSON.stringify({ version: 1, ...missing }));
}
