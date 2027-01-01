import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import {
  existsSync,
  readFileSync,
  writeFileSync,
  mkdtempSync,
  rmSync,
} from "node:fs";
import { resolve } from "node:path";
import { session } from "./session.mjs";

const [driver, inputs, root] = process.argv.slice(2);
const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");
const read = (path) => JSON.parse(readFileSync(path));
const bytes = (object) => Buffer.from(JSON.stringify(object));
const scratch = mkdtempSync(resolve(root, "checks-"));
const archive = (story) => resolve(root, "cuts", story + ".cut");
const trust = (story) => resolve(root, "trust", story + ".json");
const expected = (story) => read(resolve(root, story + ".expected"));
const original = archive("work");
const options = (path, pin) => ({
  STORY_ANCHOR: path,
  STORY_ANCHOR_SHA256: pin,
});
const environment = (story) =>
  options(trust(story), expected(story).receipt.anchor_sha256);

async function withReader(file, env, check) {
  const peer = session(driver, inputs, env, 30000, file);
  try {
    await check(peer.request);
    await peer.stop();
  } finally {
    peer.kill();
  }
}
function save(name, data) {
  const path = resolve(scratch, name);
  writeFileSync(path, data, { mode: 0o600, flag: "wx" });
  return path;
}
function access(story) {
  return {
    mode: "offline",
    read_only: true,
    locator: archive(story),
    store: expected(story).receipt.store,
  };
}
async function rejected(name, file, env, reason) {
  const start = sha(readFileSync(file));
  await withReader(file, env, async (call) => {
    assert.equal(await call("probe", {}, true), reason, name);
    assert.equal(
      await call("open", { ...access("work"), locator: file }, true),
      "incompatible",
    );
    assert.equal(await call("evidence", {}, true), "incompatible");
  });
  assert.equal(sha(readFileSync(file)), start);
  console.log("REFUSED before open", name, reason);
}

// Ephemeral fixture authority with its own trust anchor. Validate the unchanged
// profile under this issuer first, then vary exactly one authenticated field.
async function signedControls() {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const issuer = publicKey
    .export({ type: "spki", format: "der" })
    .subarray(-32)
    .toString("base64url");
  const base = read(original).document;
  for (const [name, change] of Object.entries({
    compatible: () => {},
    missing: (d) => {
      delete d.discovery;
    },
    inventory: (d) => {
      delete d.artifacts[Object.keys(d.artifacts)[0]];
    },
    missingRecord: (d) => {
      delete d.resources[Object.keys(d.resources)[0]];
    },
    missingMember: (d) => {
      delete d.discovery.members[Object.keys(d.discovery.members)[0]];
    },
    malformed: (d) => {
      d.discovery = "invalid";
    },
    swapped: (d) => {
      d.discovery = read(archive("normal")).document.discovery;
    },
    incompatible: (d) => {
      d.discovery.definitions.casefile.features.pop();
    },
    version: (d) => {
      d.discovery.version = "0.0.0";
    },
    schemas: (d) => {
      delete d.discovery.schemas[Object.keys(d.discovery.schemas)[0]];
    },
  })) {
    const document = structuredClone(base);
    document.issuer = issuer;
    change(document);
    const signature = sign(null, bytes(document), privateKey);
    assert.ok(verify(null, bytes(document), publicKey, signature));
    const data = bytes({
      document,
      signature: signature.toString("base64url"),
    });
    const anchor = {
      ...read(trust("work")),
      issuer,
      digest: sha(data),
      discovery_digest: sha(bytes(document.discovery ?? null)),
    };
    const file = save(name + ".cut", data);
    const pin = save(name + ".trust", bytes(anchor));
    const env = options(pin, sha(readFileSync(pin)));
    if (name === "compatible") {
      await withReader(file, env, async (call) => {
        await call("probe");
        await call("open", { ...access("work"), locator: file });
      });
    } else await rejected(name, file, env, "invalid_evidence");
  }
}

async function refusals() {
  const env = environment("work");
  const dead = session(driver, inputs, {
    ...env,
    BPIM_TOKEN: "public-owner-demo",
    STORY_WORKER: "public-worker-demo",
    STORY_SUBMITTER: "public-writer-demo",
    STORY_REVIEWER: "public-reader-demo",
    STORY_ARCHIVE: original,
    BPIM_BASE_URL: read(original).document.discovery.origin,
  });
  try {
    assert.equal(await dead.request("probe", {}, true), "provider_error");
    assert.equal(
      await dead.request(
        "open",
        { mode: "live", locator: resolve(root, "normal.locator") },
        true,
      ),
      "incompatible",
    );
    assert.equal(
      await dead.request("open", access("work"), true),
      "incompatible",
    );
    await dead.stop();
  } finally {
    dead.kill();
  }
  await rejected("missing anchor", original, {}, "missing_anchor");
  await rejected(
    "missing external pin",
    original,
    { STORY_ANCHOR: trust("work") },
    "untrusted_anchor",
  );
  await rejected(
    "substituted anchor",
    original,
    environment("normal"),
    "invalid_evidence",
  );
  const damaged = read(original);
  damaged.document.discovery.version = "changed";
  const raw = bytes(damaged);
  const modified = save("bad.cut", raw);
  const changedAnchor = save(
    "edited.json",
    bytes({ ...read(trust("work")), digest: sha(raw) }),
  );
  await rejected("altered discovery", modified, env, "invalid_evidence");
  await rejected(
    "changed external locator",
    original,
    { ...env, STORY_ANCHOR: changedAnchor },
    "untrusted_anchor",
  );
  await rejected(
    "invalid signature",
    modified,
    options(changedAnchor, sha(readFileSync(changedAnchor))),
    "invalid_evidence",
  );
  await rejected(
    "truncated",
    save("partial", Buffer.from("{")),
    env,
    "invalid_evidence",
  );
  const absent = resolve(scratch, "absent.cut");
  await withReader(absent, env, async (call) => {
    assert.equal(await call("probe", {}, true), "invalid_evidence");
    assert.equal(
      await call("open", { ...access("work"), locator: absent }, true),
      "incompatible",
    );
  });
  assert.equal(existsSync(absent), false);
  for (const field of [
    "store",
    "case",
    "cursor",
    "generation",
    "discovery_digest",
  ]) {
    const data = read(trust("work"));
    data[field] =
      field === "cursor" || field === "generation"
        ? data[field] + 1
        : read(trust("held"))[field];
    const invalid = save("wrong-" + field, bytes(data));
    await rejected(
      "anchor " + field,
      original,
      options(invalid, sha(readFileSync(invalid))),
      "invalid_evidence",
    );
  }
  await signedControls();
  const mutableTrust = save("swapped-key", readFileSync(trust("work")));
  await withReader(
    original,
    { ...env, STORY_ANCHOR: mutableTrust },
    async (call) => {
      await call("probe");
      writeFileSync(mutableTrust, readFileSync(trust("held")));
      assert.equal(
        await call("open", access("work"), true),
        "untrusted_anchor",
      );
    },
  );
  const copy = save("moving.cut", readFileSync(original));
  await withReader(copy, env, async (call) => {
    await call("probe");
    writeFileSync(copy, readFileSync(archive("normal")));
    assert.equal(
      await call("open", { ...access("work"), locator: copy }, true),
      "invalid_evidence",
    );
  });
}

function linksFor(story, document, links) {
  function resolvePin(pin) {
    assert.ok(pin?.rev && pin.id, "missing revision");
    const row = document.resources[pin.rev];
    assert.ok(row, "missing resource");
    assert.deepEqual(row.id, pin);
    return row.body;
  }
  function exact(row) {
    assert.deepEqual(resolvePin(row.id), row.body);
    return row.body;
  }
  if (story === "work") {
    const entry = links.evidence.at(-1);
    const report = resolvePin(entry.record);
    assert.deepEqual(report.dispatch, entry.producer);
    assert.deepEqual(report.acquisition, entry.attempt_pin);
    assert.deepEqual(report.submission, entry.submission);
    assert.deepEqual(resolvePin(links.head).outputs, links.outputs);
    assert.deepEqual(links.outputs.summary.producer, entry.producer);
    assert.equal(
      resolvePin(entry.producer.definition).digest,
      entry.producer.digest,
    );
    return;
  }
  assert.equal(links.bindings.length, 1);
  const row = links.bindings[0];
  const binding = exact(row.binding);
  const parent = exact(row.parent);
  const delivery = row.delivery;
  const settlement = delivery.settlement;
  const out = settlement.output;
  assert.equal(delivery.state, "completed");
  const parentRun = resolvePin(document.heads[parent.run.id]);
  assert.equal(parentRun.state, "completed");
  const deciding = parentRun.steps.implementation.attempts;
  assert.equal(deciding.length, 1);
  assert.deepEqual(deciding[0].attempt, binding.parent.attempt);
  assert.deepEqual(deciding[0].submission, delivery.submission);
  assert.deepEqual(deciding[0].outcome, delivery.outcome);
  assert.equal(binding.parent.parent.id, row.parent.id.id);
  assert.equal(out.producer.parent_link.id, binding.parent.id);
  const decisions = Object.values(document.resources).filter(
    (r) => r.type === "bpim/decision" && r.body.principal === "reviewer",
  );
  const denied = decisions.filter((r) => r.body.decision === "reject");
  assert.equal(denied.length, 1);
  assert.deepEqual(
    resolvePin(document.heads[denied[0].body.proposal.id]).decision,
    denied[0].id,
  );
  assert.equal(decisions.length, story === "held" ? 2 : 1);
  assert.equal(parent.run.id, settlement.parent_run.id);
  assert.deepEqual(
    binding.parent.attempt,
    resolvePin(delivery.outcome).attempt,
  );
  assert.deepEqual(
    resolvePin(delivery.submission).submission.evidence.settlement,
    settlement,
  );
  assert.deepEqual(
    resolvePin(delivery.outcome).submission,
    delivery.submission,
  );
  assert.equal(resolvePin(settlement.child).state, "completed");
  assert.equal(settlement.child.id, out.producer.run);
  assert.equal(settlement.invocation.id, out.producer.invocation);
  assert.deepEqual(
    resolvePin(settlement.invocation).definition,
    out.producer.definition,
  );
  const accepted = resolvePin(out.submission);
  assert.equal(accepted.projected.commit, out.value);
  assert.deepEqual(accepted.acquisition, out.attempt);
  assert.deepEqual(accepted.dispatch, out.producer);
  assert.deepEqual(accepted.submission.evidence.result.attempt, out.attempt);
  assert.equal(accepted.digest, out.digest);
  assert.deepEqual(settlement.binding, row.binding.id);
  assert.equal(binding.child.invocation.id, row.invocation.id.id);
  exact(row.invocation);
  exact(row.run);
  if (story === "held") {
    const state = row.continuation;
    const decision = exact(state.decision);
    const release = exact(state.release);
    assert.equal(decision.principal, "reviewer");
    assert.equal(decision.decision, "approve");
    assert.deepEqual(decision.proposal, state.request.id);
    assert.deepEqual(release.decision, state.decision.id);
    assert.deepEqual(release.held_outcome, state.held.id);
    assert.deepEqual(settlement.decision, state.decision.id);
    assert.deepEqual(settlement.release, state.release.id);
    assert.deepEqual(settlement.held, state.held.id);
    assert.deepEqual(release.child.invocation, settlement.invocation);
    assert.notEqual(row.invocation.id.id, settlement.invocation.id);
    assert.equal(row.run.body.state, "exhausted");
    assert.deepEqual(exact(state.child_outcome).attempt, out.attempt);
    assert.notDeepEqual(exact(state.held).attempt, out.attempt);
    assert.deepEqual(exact(state.decision_audit).actor, "reviewer");
    assert.deepEqual(
      exact(state.held_submission).acquisition,
      state.held.body.attempt,
    );
    assert.deepEqual(exact(state.submission).acquisition, out.attempt);
  } else {
    assert.equal(row.continuation, null);
    assert.equal(row.run.body.state, "completed");
    assert.equal(row.invocation.id.id, settlement.invocation.id);
  }
  const receipts = new Set();
  for (const [action, result] of Object.entries({
    integration: "integrated",
    retention: "retained",
    cleanup: "cleaned",
  })) {
    const event = row.effects[action];
    const receipt = exact(event.receipt);
    receipts.add(event.receipt.id.rev);
    assert.equal(event.status, result);
    assert.equal(receipt.result, result);
    assert.deepEqual(receipt.binding, row.binding.id);
    assert.equal(receipt.action, action);
    assert.deepEqual(receipt.intent, event.intent.id);
    assert.deepEqual(receipt.submission, event.submission.id);
    assert.deepEqual(receipt.attempt, exact(event.outcome).attempt);
    assert.deepEqual(exact(event.audit).receipt, event.receipt.id);
    assert.deepEqual(exact(event.submission).acquisition, receipt.attempt);
  }
  assert.equal(receipts.size, 3);
  assert.deepEqual(
    row.effects.cleanup.receipt.body.precondition,
    row.effects.retention.receipt.id,
  );
  assert.equal(row.effects.integration.receipt.body.subject, out.value);
}

async function compare(story) {
  const file = archive(story);
  const { proof, receipt, links, now } = expected(story);
  const env = environment(story);
  assert.equal(sha(readFileSync(file)), receipt.sha256);
  const input = access(story);
  await withReader(file, env, async (call) => {
    assert.equal(await call("open", input, true), "incompatible");
    const probe = await call("probe");
    assert.ok(probe.read_only);
    assert.equal(probe.backend_version, proof.document.discovery.version);
    assert.equal(probe.source_revision, proof.document.discovery.binding);
    assert.deepEqual(probe.recorded, proof.document.discovery);
    assert.deepEqual(probe.store, receipt.store);
    assert.equal(probe.cut, receipt.cut);
    for (const overrides of [
      { mode: "live" },
      { mode: "create" },
      { read_only: false },
      { store: "foreign" },
      { locator: archive(story === "work" ? "normal" : "work") },
    ])
      await call("open", { ...input, ...overrides }, true);
    const opened = await call("open", input);
    assert.equal(opened.read_only, true);
    assert.deepEqual(opened.store, receipt.store);
    assert.equal(opened.cut, receipt.cut);
    assert.deepEqual(
      opened.profile,
      proof.document.discovery.definitions.casefile,
    );
    const observed = await call("evidence");
    assert.deepEqual(observed, proof);
    const d = observed.document;
    assert.equal(d.cursor, d.events.at(-1).sequence);
    assert.deepEqual(
      Object.keys(d.discovery.members),
      Object.keys(d.discovery.schemas),
    );
    assert.equal(
      Object.keys(d.discovery.members).length,
      d.discovery.catalog.body.members.length,
    );
    for (const item of d.discovery.catalog.body.members) {
      const member = d.discovery.members[item.name];
      for (const [field, pin] of Object.entries(d.discovery.schemas[item.name]))
        assert.equal(sha(bytes(member.body.signature[field])), pin);
    }
    assert.equal(d.counts.revisions, Object.keys(d.resources).length);
    assert.equal(d.counts.heads, Object.keys(d.heads).length);
    assert.equal(d.counts.events, d.events.length);
    for (const [id, pin] of Object.entries(d.heads)) {
      assert.deepEqual(d.history[id].at(-1), pin);
      assert.deepEqual(d.resources[pin.rev].id, pin);
    }
    assert.deepEqual(await call("inspect"), now);
    const example =
      story === "work"
        ? links.evidence.at(-1).record
        : links.bindings[0].delivery.submission;
    const record = await call("resource", { pin: example });
    assert.deepEqual(record, d.resources[example.rev]);
    await call(
      "resource",
      { pin: { ...example, id: "missing-resource" } },
      true,
    );
    for (const [key, info] of Object.entries(observed.document.artifacts)) {
      const content = Buffer.from(
        (await call("artifact", { path: key })).bytes,
      );
      assert.deepEqual(content, Buffer.from(info.bytes, "base64url"));
      assert.deepEqual(observed.inventory[key], {
        size: info.length,
        sha256: info.sha256,
      });
      assert.equal(content.length, info.length);
      assert.equal(sha(content), info.sha256);
    }
    assert.ok(Object.keys(observed.inventory).length);
    linksFor(story, observed.document, links);
    for (const op of [
      "mount",
      "claim",
      "submit",
      "invoke",
      "answer",
      "export",
      "delivery_story",
      "create_owner",
    ])
      assert.equal(await call(op, {}, true), "read_only");
    assert.deepEqual(await call("inspect"), now);
  });
  assert.equal(sha(readFileSync(file)), receipt.sha256);
  console.log(
    "PASS disconnected",
    story,
    receipt.cut,
    Object.keys(proof.inventory).length,
  );
}
try {
  const hashes = ["work", "normal", "held"].map((story) =>
    sha(readFileSync(archive(story))),
  );
  await refusals();
  for (const story of ["work", "normal", "held"]) await compare(story);
  assert.deepEqual(
    ["work", "normal", "held"].map((story) =>
      sha(readFileSync(archive(story))),
    ),
    hashes,
  );
} finally {
  rmSync(scratch, { recursive: true, force: true });
}
