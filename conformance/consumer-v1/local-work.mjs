import { saveControl } from "./round-controls.mjs";
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { session } from "./session.mjs";
import { digest, mountStory, launch } from "./work.mjs";

// Project only observations common to both public protocols. Never synthesize a
// provider contract number, a missing receipt or a command identification.
function relationships(rule, data) {
  const lookup = (path) =>
    path.split(".").reduce((node, key) => {
      assert.ok(
        node != null && Object.hasOwn(node, key),
        "missing relation endpoint",
      );
      return node[key];
    }, data);
  for (const group of rule.equal ?? []) {
    const first = lookup(group[0]);
    assert.ok(first != null);
    for (const name of group.slice(1)) assert.deepEqual(lookup(name), first);
  }
  for (const group of rule.distinct ?? []) {
    const ids = group.map(lookup);
    assert.equal(new Set(ids).size, ids.length);
  }
}
function values(rule, actual) {
  for (const [key, value] of Object.entries(actual))
    assert.deepEqual(value, rule.values[key], key);
}
export async function incompatible(driver, inputs, locator, mode, revision) {
  const offset = readFileSync(process.env.STORY_RECEIPTS).length;
  const peer = session(driver, inputs, { STORY_REQUIRE_REVISION: revision });
  try {
    const call = peer.request;
    const refusal = await call("probe", {}, true);
    assert.equal(refusal, "incompatible");
    assert.equal(await call("open", { mode, locator }, true), "incompatible");
    await peer.stop();
    const rows = readFileSync(process.env.STORY_RECEIPTS)
      .subarray(offset)
      .toString()
      .trim()
      .split("\n");
    assert.ok(rows.length);
    for (const row of rows)
      assert.match(row, /^GET\t(?:\/|\/target|\/sys\/capabilities)\t200$/);
    return refusal;
  } finally {
    peer.kill();
  }
}
async function fresh(driver, inputs, locator, mode) {
  const peer = session(driver, inputs, {}, 60000);
  try {
    const probe = await peer.request("probe");
    const opened = await peer.request("open", { locator, mode });
    return { peer, call: peer.request, probe, opened };
  } catch (error) {
    peer.kill();
    throw error;
  }
}

export async function exercise(
  { driver, inputs, scratch, story, edition, scenario, expected },
  name,
) {
  const rules = expected.cases;
  const location = resolve(scratch, "session-" + name);
  const invalid = "0".repeat(64);
  const admission = await incompatible(
    driver,
    inputs,
    location,
    "create",
    invalid,
  );
  assert.ok(!existsSync(location));
  let { peer, call, opened, probe } = await fresh(
    driver,
    inputs,
    location,
    "create",
  );
  try {
    const { registry, schema, mounts } = await mountStory(
      call,
      inputs,
      edition,
      opened.profile,
      story,
    );
    const leaf = mounts.find((m) => m.alias === "leaf");
    const byAlias = Object.fromEntries(mounts.map((m) => [m.alias, m]));
    const revisions = {
      verified: true,
      process_definition_sha256: leaf.source_sha256,
      worker_role_sha256: story.owner.roles["role-input"].sha256,
      plan_a_sha256: byAlias.a.source_sha256,
      plan_b_sha256: byAlias.b.source_sha256,
    };
    values(rules["mount-pins"], revisions);
    relationships(rules["mount-pins"], revisions);
    const { accepts, role, step } = rules["accepts-schema"].values;
    for (const [key, field] of Object.entries(accepts))
      assert.deepEqual(schema.accepts[key], { required: false, ...field });
    assert.deepEqual(
      Object.keys(schema.accepts).sort(),
      Object.keys(accepts).sort(),
    );
    assert.equal(schema.role, role);
    assert.equal(schema.element, step);
    const owner = await call("create_owner", {
      ...story.owner,
      edition: name === "retry" ? "b" : "a",
    });
    const approval = (await call("record", { pin: owner.plan_pin })).body;
    assert.deepEqual(approval, owner.stored);
    assert.equal(approval.subject, scenario.logical_names.owner);
    assert.equal(approval.dependent, scenario.logical_names.dependent);
    const editionAlias = name === "retry" ? "b" : "a";
    assert.equal(owner.plan, registry[editionAlias]);
    assert.equal(approval.mounted_plan.source, byAlias[editionAlias].source);
    assert.equal(
      approval.mounted_plan.source_id,
      byAlias[editionAlias].source_id,
    );
    const [work, review] = approval.formula_pins;
    const rel = (pin) => `${pin.id}@${pin.rev}`;
    assert.equal(rel(work), registry.leaf);
    assert.equal(rel(review), registry.checks);
    assert.deepEqual(approval.hook_bindings.review.definition, review);
    assert.deepEqual(approval.hook_bindings.approval.definition, review);
    assert.deepEqual(approval.closure.review, review);
    assert.deepEqual(approval.closure.approval, review);
    assert.equal(approval.hook_bindings.review.required, true);
    const reviewRole = story.owner.roles["agent-input"];
    for (const hook of ["review", "approval"]) {
      const binding = approval.hook_bindings[hook];
      const selector = scenario.logical_names[hook + "_process"];
      const element = scenario.logical_names[hook + "_step"];
      assert.equal(binding.selector, selector);
      const task = await call("describe", {
        definition: rel(binding.definition),
        process: binding.selector,
        element,
      });
      assert.equal(task.digest, byAlias.checks.digest);
      assert.equal(task.source_id, byAlias.checks.source_id);
      assert.equal(task.element, element);
      const executor = task.provenance.nodes[element].executor;
      if (hook === "review") {
        assert.equal(executor.role, reviewRole.role);
        assert.equal(executor.kind, "agent");
        assert.equal(
          task.provenance.nodes[element].policy.rework.max_cycles,
          0,
        );
        const input = approval.role_pins[executor.role];
        assert.equal(input.digest, reviewRole.sha256);
        const item = await call("record", { pin: input.pin });
        assert.equal(item.body.path, executor.role);
        assert.equal(
          item.body.source,
          readFileSync(resolve(inputs, reviewRole.file), "utf8"),
        );
      } else assert.deepEqual(executor, { kind: "observer" });
    }
    const rolePin = approval.role_pins[role];
    const input = await call("record", { pin: rolePin.pin });
    assert.equal(input.body.path, role);
    assert.equal(rolePin.digest, revisions.worker_role_sha256);
    assert.equal(
      input.body.source,
      readFileSync(
        resolve(inputs, story.owner.roles["role-input"].file),
        "utf8",
      ),
    );
    assert.ok(owner.dependency.rev);
    const edge = await call("record", { pin: owner.dependency });
    assert.equal(edge.body.dependent, owner.dependent);
    assert.equal(edge.body.prerequisite, owner.owner);
    const { run, caller, acquire } = await launch(
      call,
      owner,
      registry,
      story.names,
    );
    let lease = await acquire();
    const submit = (body) => ({
      ...lease,
      ...body,
      result_digest: digest(body),
    });
    if (name === "retry" || name === "failure") {
      const key = name === "retry" ? "missing-summary" : "wrong-artifacts";
      const original = scenario.worker[key];
      const rule = rules[key].values;
      const field = rule.invalid_field.split(".").at(-1);
      assert.equal(original.status, scenario.worker.valid.status);
      assert.ok(
        !Object.hasOwn(original.outputs, field) ||
          typeof original.outputs[field] !== typeof story.valid.outputs[field],
      );
      const failed = {
        kind: "fail",
        reason: rule.reason_prefix + rule.invalid_field,
      };
      const response = await call("submit", submit(failed));
      assert.equal(response.ack.kind, rule.attempt_kind);
      const pending = await call("outcome", { run });
      assert.equal(pending.attempts[0].reason, failed.reason);
      assert.equal(pending.terminal, false);
      assert.equal(pending.success, false);
      assert.deepEqual(pending.outputs, {});
      const prior = lease.attempt;
      lease = await acquire();
      assert.notEqual(prior, lease.attempt);
      if (name === "failure") {
        await call("submit", submit(failed));
        const final = await call("outcome", { run });
        assert.equal(final.attempts.length, 2);
        assert.equal(final.terminal, true);
        assert.equal(final.success, false);
        assert.deepEqual((await call("ready", { run })).occurrences, []);
        await peer.stop();
        console.log("independent bounded failure exhausted");
        return;
      }
    }
    const before = await call("cursor");
    const packet = story.valid;
    const responses = [];
    for (const key of ["missing-summary", "wrong-artifacts"]) {
      const item = scenario.worker[key];
      responses.push(
        await call(
          "submit",
          submit({ kind: "complete", outputs: item.outputs, result: item }),
          true,
        ),
      );
      assert.deepEqual(await call("cursor"), before);
    }
    const wrong = scenario.worker["wrong-projected-summary"];
    const invalidPacket = {
      ...packet,
      outputs: { ...packet.outputs, ...wrong },
    };
    const invalidResponse = await call("submit", submit(invalidPacket), true);
    assert.deepEqual(await call("cursor"), before);
    const afterInvalid = await call("cursor");
    assert.equal((await call("outcome", { run })).terminal, false);
    const command = submit(packet);
    const pid = peer.pid;
    await peer.loseReply("submit", command);
    await incompatible(driver, inputs, location, "live", invalid);
    const reopened = await fresh(driver, inputs, location, "live");
    peer = reopened.peer;
    call = reopened.call;
    assert.notEqual(peer.pid, pid);
    assert.equal(reopened.opened.store, opened.store);
    const history = await call("outcome", { run });
    assert.equal(history.success, true);
    assert.equal(history.attempts.length, name === "retry" ? 2 : 1);
    const entry = history.evidence.at(-1);
    const projected = history.outputs.summary;
    const repeatMarker = await call("cursor");
    assert.notDeepEqual(repeatMarker, before);
    assert.deepEqual(entry.typed_result.producer, entry.producer);
    assert.deepEqual(entry.typed_result.outputs, packet.outputs);
    assert.deepEqual(entry.attempt_pin, entry.typed_result.attempt);
    assert.equal(entry.producer.digest, schema.digest);
    assert.deepEqual(entry.producer.definition, caller.observed.definition);
    assert.deepEqual(entry.producer.plan_pin, caller.observed.plan_pin);
    assert.deepEqual(entry.result, packet.result);
    assert.equal(digest(entry.submission), entry.digest);
    assert.equal(entry.ack.result_digest, command.result_digest);
    assert.deepEqual(projected.submission, entry.record);
    assert.deepEqual(projected.producer, entry.producer);
    assert.deepEqual(projected.attempt, entry.attempt_pin);
    assert.equal(projected.digest, entry.digest);
    const accepted = entry.ack;
    const retry = await call("submit", command);
    const cursor = await call("cursor");
    assert.equal(retry.replayed, true);
    assert.deepEqual(retry.ack.submission, entry.record);
    assert.deepEqual(cursor, repeatMarker);
    for (const [key, value] of Object.entries(accepted))
      assert.deepEqual(retry.ack[key], value);
    const retained = await call("submit", command);
    assert.deepEqual(retained.ack, retry.ack);
    const other = scenario.worker.conflicting;
    const conflict = await call(
      "submit",
      submit({ ...packet, outputs: other.outputs, result: other }),
      true,
    );
    if (process.env.CYCLE_CONTROL_DIR && name === "success") {
      const unchanged = await call("cursor");
      const latest = await call("outcome", { run });
      const evidence = {
        manifest: probe.manifest,
        admission,
        before,
        afterInvalid,
        invalidResponse,
        missingResponse: responses[0],
        entry,
        projection: projected,
        first: repeatMarker,
        replay: retry,
        second: cursor,
        conflict,
        unchanged,
        latest,
        history: history,
        pid,
        successor: peer.pid,
      };
      saveControl(process.env.CYCLE_CONTROL_DIR, "local", evidence);
    }
    assert.deepEqual(await call("cursor"), cursor);
    assert.deepEqual(await call("outcome", { run }), history);
    const receipt = history.evidence.at(-1).ack;
    assert.equal(schema.provenance.end, story.names.work_end);
    assert.deepEqual(JSON.parse(entry.submission.evidence.report), packet);
    assert.equal(accepted.occurrence, lease.occurrence);
    assert.equal(accepted.attempt, lease.attempt);
    assert.equal(entry.producer.run, run);
    assert.equal(entry.producer.step, story.names.work_step);
    const projection = {
      producer:
        projected.producer.step === story.names.work_step
          ? entry.ack.occurrence
          : null,
    };
    const evidence = { ...receipt };
    const observed = {
      ready: lease,
      claim: lease,
      accepted,
      projection,
      evidence,
      invocation: { run },
      caller,
      owner: { id: owner.owner },
      mount: leaf,
    };
    relationships(rules["summary-projection"], observed);
    values(rules["summary-projection"], {
      outcome: history.outcome,
      success: history.success,
      end: schema.provenance.end,
      summary: projected.value,
      producer_element: entry.producer.step,
      artifact_sha256: entry.result.artifact_sha256,
    });
    const checkCursor = (point) => {
      assert.ok(point.head && Number.isInteger(point.seq));
      return { head: point.head, seq: point.seq };
    };
    const receipts = {
      ...observed,
      initial: { ...command, store: opened.store },
      reopened: { run: history.run, store: reopened.opened.store },
      recovered: receipt,
      ack: retry.ack,
      retry: { ...retry.ack, ack: retry.ack },
      recorded_ack: retained.ack,
      cursor_before_retry: checkCursor(repeatMarker),
      cursor_after_retry: checkCursor(cursor),
      producer: { pid },
      successor: { pid: peer.pid },
    };
    relationships(rules["lost-ack-replay"], receipts);
    relationships(rules["conflicting-replay"], {
      original_ack: retry.ack,
      retained_ack: retained.ack,
      cursor_before_conflict: checkCursor(cursor),
      cursor_after_conflict: checkCursor(await call("cursor")),
    });
    await peer.stop();
    console.log("work observations", name, "passed");
  } finally {
    peer.kill();
  }
}
