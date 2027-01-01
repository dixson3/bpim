import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { session } from "./session.mjs";

// Consumer requirements and the observed live catalog use different namespaces.
// This is a dispatch boundary for public Client operations, never a driver reply.
const operations = {
  graph_mount: ["publish-definition", "validate-definition"],
  invoke: ["invoke-definition"],
  run_outcomes: ["process-result"],
  attempt_identity: ["authorize-run", "claim", "complete"],
  guarded_close: ["enable-guard", "answer-request", "close-occurrence"],
  repeat_rounds: ["enable-guard", "seal-guard", "answer-request"],
  export_restore: ["export", "case-recovery"],
  offline_inspection: ["case-evidence"],
};
function compare(probe, requirements) {
  const members = new Map(probe.manifest.members.map((m) => [m.name, m.rev]));
  const gaps = [];
  for (const capability of Object.keys(requirements.capabilities)) {
    const commands = operations[capability];
    assert.ok(commands?.length, "unmapped consumer capability");
    for (const command of commands)
      assert.equal(typeof members.get(command), "string", command);
    if (
      !Number.isInteger(probe.capabilities?.[capability]?.version) ||
      probe.capabilities[capability].version <
        requirements.capabilities[capability]
    )
      gaps.push("capability");
  }
  for (const key of Object.keys(requirements.binding_features))
    if (!probe.binding_features?.includes(key)) gaps.push("binding");
  if (!requirements.contract.compatible.includes(probe.contract?.version))
    gaps.push("contract");
  for (const [key, value] of Object.entries(requirements.backend.required))
    if (probe.backends?.[requirements.backend.name]?.[key] !== value)
      gaps.push("backend");
  return gaps;
}

// Apply each supplied delta to a copy of the consumer requirement envelope.
// This checks the expected relation even when the service has another ABI.
function mutation(profile, change, rule) {
  const copy = structuredClone(profile);
  if (change.remove_binding) {
    const name = change.remove_binding;
    assert.ok(Object.hasOwn(copy.binding_features, name));
    delete copy.binding_features[name];
    assert.equal(rule.feature, name);
    assert.equal(rule.required, profile.binding_features[name]);
    assert.equal(rule.observed, null);
  } else if (rule.capability) {
    const label = rule.capability;
    assert.ok((change.remove ?? change.replace).split(".").includes(label));
    if (change.remove) delete copy.capabilities[label];
    else copy.capabilities[label] = change.value;
    assert.equal(rule.required, profile.capabilities[label]);
    assert.equal(rule.observed, copy.capabilities[label] ?? null);
    assert.ok((copy.capabilities[label] ?? -1) < profile.capabilities[label]);
  } else if (rule.backend) {
    const feature = change.replace.split(".").at(-1);
    copy.backend.required[feature] = change.value;
    assert.deepEqual(rule.required, profile.backend.required);
    assert.deepEqual(rule.observed, copy.backend.required);
    assert.notDeepEqual(rule.required, rule.observed);
  } else {
    assert.ok(rule.contract);
    assert.deepEqual(rule.required, profile.contract.compatible);
    assert.deepEqual(rule.observed, {
      ...profile.contract,
      compatible: change.value,
    });
    assert.notDeepEqual(rule.observed, rule.required);
  }
}
export async function preflight(
  { driver, inputs, scratch },
  story,
  expected,
  profile,
) {
  const negative = story.admission_probes;
  const oracle = expected.admission;
  assert.equal(negative.length, 8);
  const initial = oracle.baseline;
  assert.equal(initial.admitted, true);
  const peer = session(driver, inputs);
  const locator = join(scratch, "existing");
  const receipt = process.env.STORY_RECEIPTS;
  try {
    const invoke = peer.request;
    const probe = await invoke("probe");
    const gaps = compare(probe, profile);
    assert.ok(gaps.includes("contract") && gaps.includes("backend"));
    console.log(
      "Draft baseline unsupported. Native catalog mapped:",
      Object.keys(profile.capabilities).length,
      "contract and backend differences:",
      gaps.filter((k) => k === "contract" || k === "backend").length,
      "missing bindings:",
      gaps.filter((k) => k === "binding").length,
    );
    for (const change of negative) {
      const existing = change.destination === negative.at(-1).destination;
      if (existing) await invoke("open", { mode: "create", locator });
      const path = existing ? locator : join(scratch, "absent");
      const before = existing ? await invoke("cursor") : null;
      const size = readFileSync(receipt).length;
      const readOnly = session(driver, inputs);
      let discovered;
      try {
        discovered = await readOnly.request("probe");
        await readOnly.stop();
      } finally {
        readOnly.kill();
      }
      assert.equal(discovered.source_revision, probe.source_revision);
      const rule = oracle[change.case];
      mutation(profile, change, rule);
      assert.ok(rule.problem);
      assert.ok(compare(discovered, profile).length);
      const rows = readFileSync(receipt)
        .subarray(size)
        .toString()
        .trim()
        .split("\n");
      assert.ok(rows.length > 0);

      for (const row of rows)
        assert.match(row, /^GET\t(?:\/|\/target|\/sys\/capabilities)\t200$/);
      assert.equal(existsSync(path), existing);
      if (existing) assert.deepEqual(await invoke("cursor"), before);
    }
    assert.equal(oracle.all_refusals.store_open_calls, 0);
    assert.equal(oracle.all_refusals.write_calls, 0);
    assert.equal(oracle.absent_destination_refusals.destination_exists, false);
    assert.equal(
      oracle.populated_destination_refusal.durable_state_unchanged,
      true,
    );
    await peer.stop();
    console.log(
      "Admission refusal checks 7 fresh and 1 existing, discovery GETs only",
    );
  } finally {
    peer.kill();
  }
}
