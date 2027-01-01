// Public #84 supplement. Synthetic events only. No graph, session service,
// model, process supervisor, external repository or real writer is involved.
import assert from "node:assert/strict";
import { createHash, randomUUID } from "node:crypto";
import {
  appendFileSync,
  readFileSync,
  writeFileSync,
  rmSync,
  renameSync,
  mkdirSync,
} from "node:fs";
import { resolve } from "node:path";
import { session } from "./session.mjs";

const [driver, inputs, root, mode] = process.argv.slice(2);
process.umask(0o077);
const path = (...p) => resolve(root, ...p);
const read = (p) => JSON.parse(readFileSync(p));
const hash = (b) => createHash("sha256").update(b).digest("hex");
const ordered = (_, x) =>
  x && typeof x === "object" && !Array.isArray(x)
    ? Object.fromEntries(
        Object.keys(x)
          .sort()
          .map((k) => [k, x[k]]),
      )
    : x;
const encode = (x) => JSON.stringify(x, ordered);
const save = (p, x) => writeFileSync(p, encode(x), { mode: 0o600 });
// Recovery reads carry a fresh provider clock. Retain the entire response in
// captures, but compare the stable case coordinates, sequence and all bindings.
function snapshot({ case: id, generation, store, cursor, bindings }) {
  return { case: id, generation, store, cursor, bindings };
}
function record(key, kind, entry) {
  appendFileSync(resolve(folder(key), kind), encode(entry) + "\n", {
    mode: 0o600,
  });
}
function records(key, kind) {
  return readFileSync(resolve(folder(key), kind), "utf8")
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
}
const cases = [
  "normal",
  "interrupted",
  "session",
  "turn",
  "attempt",
  "active",
  "ambiguous",
  "unreleased",
  "launch",
  "late",
  "changed",
  "pending",
  "reply",
  "artifacts",
  "worker",
  "old",
  "idle",
  "no-reply",
];
const successful = new Set(["normal", "interrupted"]);
const locator = (k) => path(k + ".locator");
const folder = (k) => path(k + ".consumer");
const serial = ["integrate", "retain", "cleanup"];
async function connect(key, create = false, cut) {
  const peer = session(
    driver,
    inputs,
    cut
      ? {
          STORY_ANCHOR: path(key + ".anchor"),
          STORY_ANCHOR_SHA256: cut.anchor_sha256,
        }
      : {},
    60000,
    cut?.file,
  );
  try {
    const call = peer.request;
    await call("probe");
    const opened = await call(
      "open",
      cut
        ? {
            mode: "offline",
            read_only: true,
            locator: cut.file,
            store: cut.store,
          }
        : { mode: create ? "create" : "live", locator: locator(key) },
    );
    if (cut) assert.equal(opened.read_only, true);
    return peer;
  } catch (err) {
    peer.kill();
    throw err;
  }
}

// The simulator writes an actual formatted file and two explicit closure
// assertions. An idle process, elapsed time or an envelope never implies release.
function writeDelivery(key, origin) {
  const file = (n) => resolve(folder(key), n);
  const bytes = Buffer.from("Finished synthetic delivery.\n");
  writeFileSync(file("delivery.txt"), bytes, { flag: "wx" });
  record(key, "effects", {
    launch: origin.id,
    digest: hash(readFileSync(file("delivery.txt"))),
  });
  const link = structuredClone(origin);
  if (key === "session") link.session = randomUUID();
  if (key === "turn") link.turn = randomUUID();
  if (key === "attempt") link.attempt.rev = randomUUID();
  const ownership = origin.ownership;
  const reply = {
    link,
    status: "succeeded",
    ownership,
    outputs: {
      summary: "Checked synthetic delivery",
      artifacts: ["delivery.txt"],
    },
  };
  if (key === "artifacts") reply.outputs.artifacts.push("../unlisted.txt");
  if (key === "reply") reply.status = "unknown";
  const release = {
    worker: origin.session,
    turn: origin.turn,
    launch: origin.id,
    writer: origin.writer,
    worker_closed: key !== "worker",
    writer_closed: key !== "active",
    exclusive: key !== "ambiguous",
    reply: hash(encode(reply)),
    artifact: hash(bytes),
  };
  if (key !== "no-reply") save(file("reply"), reply);
  if (!["unreleased", "idle"].includes(key)) save(file("release"), release);
  if (key === "launch") rmSync(file("launch"));
  return { launch: origin, reply, release, artifact: hash(bytes) };
}
const errors = {
  session: "wrong launch, run, attempt, session or turn",
  turn: "wrong launch, run, attempt, session or turn",
  attempt: "wrong launch, run, attempt, session or turn",
  old: "wrong launch, run, attempt, session or turn",
  late: "original deadline expired",
  worker: "worker not released",
  active: "writer active or ambiguous",
  ambiguous: "writer active or ambiguous",
  unreleased: "positive writer release absent",
  idle: "positive writer release absent",
  changed: "post-format artifact changed",
  pending: "post-format artifact changed",
  launch: "missing launch",
  reply: "invalid result envelope",
  artifacts: "invalid result envelope",
  "no-reply": "missing reply",
};
function correlate(trace) {
  const { launch, proof, receipt, events, dispatches, effects, parent } = trace;
  assert.equal(dispatches.length, 1, "dispatch count");
  assert.equal(effects.length, 1, "external effect count");
  assert.deepEqual(dispatches[0], launch);
  assert.deepEqual(effects[0], { launch: launch.id, digest: proof.artifact });
  assert.deepEqual(proof.launch, launch, "original launch");
  assert.deepEqual(proof.reply.link, launch, "turn binding");
  assert.equal(proof.reply.status, "succeeded", "result status");
  assert.equal(proof.reply.ownership, launch.ownership);
  assert.deepEqual(proof.reply.outputs, {
    summary: "Checked synthetic delivery",
    artifacts: ["delivery.txt"],
  });
  const release = proof.release;
  assert.equal(release.launch, launch.id);
  assert.equal(release.worker, launch.session, "worker identity");
  assert.equal(release.turn, launch.turn);
  assert.equal(release.writer, launch.writer, "writer identity");
  assert.equal(release.worker_closed, true, "worker release");
  assert.equal(release.writer_closed, true, "writer release");
  assert.equal(release.exclusive, true, "exclusive writer");
  assert.equal(release.reply, hash(encode(proof.reply)), "reply digest");
  assert.equal(release.artifact, proof.artifact, "formatted bytes");
  assert.ok(
    events.answered <= events.released && events.released <= launch.deadline,
    "first deadline",
  );
  assert.equal(receipt.value.run.id, launch.run.id, "accepted run");
  assert.equal(
    receipt.value.occurrence.id,
    launch.occurrence.id,
    "accepted occurrence",
  );
  assert.deepEqual(trace.replay, receipt, "original receipt");
  assert.equal(trace.conflict, "conflict", "changed replay");
  assert.equal(trace.denied, "forbidden", "submit authority");
  assert.equal(
    trace.parentClose.ack.value.submission.rev,
    parent.delivery.submission.rev,
    "parent acceptance",
  );
}
function resolveRow(doc, pin) {
  const row = doc.resources[pin.rev];
  assert.ok(row, "missing durable row");
  assert.deepEqual(row.id, pin, "revision identity");
  return row.body;
}
function checkHistory(trace, doc) {
  correlate(trace);
  const { launch, proof, receipt, parent, original, atClose } = trace;
  const get = (p) => resolveRow(doc, p);
  assert.equal(doc.case.id, launch.store, "store");
  assert.equal(doc.case.generation, launch.generation, "installation");
  assert.equal(parent.parent.id.id, trace.parentID, "initiating parent");
  assert.equal(parent.binding.body.child.run.id, trace.start.value.child.id);
  assert.equal(
    parent.binding.body.child.invocation.id,
    parent.invocation.id.id,
  );
  assert.equal(parent.run.id.id, trace.start.value.child.id);
  assert.equal(parent.run.body.invocation, parent.invocation.id.id);
  assert.deepEqual(parent.binding.body.child.run, trace.start.value.child);
  assert.equal(
    parent.binding.body.child.steps.verify.occurrence.id,
    launch.occurrence.id,
  );
  assert.equal(parent.binding.body.parent.generation, launch.generation);
  assert.deepEqual(
    parent.binding.body.parent.attempt,
    trace.parentClose.command.input.attempt,
  );
  assert.deepEqual(
    parent.binding.body.run,
    trace.parentClose.command.input.run,
  );
  assert.equal(
    trace.parentClose.command.input.occurrence.id,
    parent.owner.id.id,
  );
  assert.notEqual(launch.attempt.id, parent.binding.body.parent.attempt.id);
  assert.equal(original.delivery.state, "open", "unsettled delivery");
  assert.equal(original.run.body.state, "completed");
  assert.equal(
    original.delivery.successor.id,
    original.parent.body.steps.integrate.occurrence.id,
  );
  assert.equal(original.delivery.submission, undefined);
  assert.equal(original.effects.integration.ready, false);
  assert.deepEqual(parent.binding, original.binding);
  assert.equal(parent.submissions.length, 1, "acceptance count");
  const packet = receipt.value;
  assert.equal(doc.history[packet.submission.id].length, 1);
  assert.deepEqual(packet.submission, parent.submissions[0].id);
  const row = get(packet.submission);
  assert.deepEqual(row, parent.submissions[0].body);
  assert.deepEqual(row.acquisition, launch.attempt, "actual attempt");
  assert.deepEqual(row.occurrence, launch.occurrence);
  assert.deepEqual(row.run, launch.run);
  assert.equal(row.digest, packet.digest);
  assert.equal(row.actor, row.submitter);
  assert.notEqual(row.actor, row.worker);
  assert.equal(get(packet.audit).operation, "complete");
  assert.equal(get(packet.audit).actor, row.submitter);
  assert.deepEqual(
    JSON.parse(row.submission.evidence.report),
    proof,
    "provider evidence",
  );
  const output = parent.run.body.outputs.commit;
  assert.equal(output.value, row.submission.commit);
  assert.equal(output.digest, packet.digest);
  assert.deepEqual(output.attempt, launch.attempt);
  assert.deepEqual(output.submission, packet.submission);
  assert.equal(output.producer.step, "verify");
  assert.equal(output.producer.invocation, parent.invocation.id.id);
  assert.deepEqual(output.producer, row.dispatch);
  const attempts = parent.run.body.steps.verify.attempts;
  assert.equal(attempts.length, 1);
  assert.deepEqual(attempts[0].attempt, launch.attempt);
  assert.deepEqual(attempts[0].submission, packet.submission);
  assert.equal(parent.delivery.state, "completed");
  for (const field of [
    "audit",
    "child_outcome",
    "observed_run",
    "outcome",
    "settlement",
    "submission",
  ])
    assert.deepEqual(parent.delivery[field], atClose.delivery[field]);
  assert.equal(atClose.delivery.ready, true);
  assert.equal(parent.delivery.ready, false);
  assert.equal(
    parent.delivery.successor.id,
    parent.parent.body.steps.integrate.occurrence.id,
    "successor",
  );
  const seal = parent.delivery.settlement;
  assert.deepEqual(
    seal,
    get(parent.delivery.submission).submission.evidence.settlement,
  );
  assert.deepEqual(
    seal,
    trace.parentClose.command.input.submission.evidence.settlement,
  );
  assert.deepEqual(seal.binding, parent.binding.id);
  assert.deepEqual(seal.child, parent.run.id);
  assert.deepEqual(seal.invocation, parent.invocation.id);
  assert.deepEqual(
    seal.subject,
    parent.binding.body.parent.subject,
    "bound subject",
  );
  assert.deepEqual(seal.evidence, packet.evidence, "child evidence");
  assert.deepEqual(seal.parent_run, parent.delivery.observed_run);
  assert.deepEqual(get(seal.child), parent.run.body);
  assert.equal(row.dispatch.run, parent.run.id.id);
  assert.deepEqual(
    parent.binding.body.child.invocation,
    trace.start.value.invocation,
  );
  assert.deepEqual(seal.output, output, "settled output");
  assert.deepEqual(parent.delivery.audit, trace.parentClose.ack.value.audit);

  for (const step of ["implementation", ...serial]) {
    const id = parent.parent.body.steps[step].occurrence.id;
    const head = get(doc.heads[id]);
    assert.equal(head.state, "completed", step + " completion");
    if (step === "implementation") assert.equal(parent.owner.id.id, id);
    else {
      const effect =
        parent.effects[
          step === "integrate"
            ? "integration"
            : step === "retain"
              ? "retention"
              : step
        ];
      assert.equal(effect.state, "completed");
      assert.deepEqual(get(effect.submission.id), effect.submission.body);
      assert.equal(effect.submission.body.occurrence.id, id);
      assert.equal(doc.history[effect.submission.id.id].length, 1);
    }
  }
}
function checkRefusal(row) {
  const { launch, summary, detail, again, prior, after } = row;
  assert.equal(detail.state, "refused", "refusal state");
  assert.deepEqual(summary.launch, launch);
  assert.deepEqual(summary.refusal, detail.refusal, "summary evidence");
  assert.deepEqual(detail.refusal.original, launch, "held attempt");
  assert.equal(detail.refusal.missing, errors[row.key], "refusal reason");
  assert.match(detail.refusal.action, /^Hold this attempt/, "operator action");
  assert.deepEqual(again, detail, "repeat refusal");
  assert.deepEqual(snapshot(after), snapshot(prior), "refusal mutation");
  assert.equal(row.dispatches.length, 1, "dispatch count");
  assert.equal(
    row.after.bindings[0].submissions.length,
    0,
    "unexpected submit",
  );
  assert.equal(
    row.after.bindings[0].delivery.state,
    "open",
    "unexpected closure",
  );
  assert.equal(row.after.bindings[0].effects.integration.ready, false);
  assert.equal(row.after.bindings[0].effects.integration.submission, undefined);
  assert.equal(row.detail.receipt, undefined, "unexpected receipt");
}
function perturb(check, base, changes) {
  check(base);
  for (const [message, change] of changes) {
    const copy = structuredClone(base);
    change(copy);
    assert.throws(
      () => check(copy),
      (e) => e.code === "ERR_ASSERTION" && e.message.startsWith(message),
    );
    check(base);
    if (process.env.CASEFILE_PUBLIC_MEMBERS === "1") {
      // Constant public check names only. No trace or mutation is exported.
      if (message === "external effect count") console.log("REFUSED extra-effect");
      if (message === "original receipt") console.log("REFUSED changed-receipt");
      if (message === "acceptance count") console.log("REFUSED duplicate-submit");
      if (message === "successor") console.log("REFUSED changed-successor");
    }
  }
}
const actors = new Set();
async function fresh(key, fn, create = false) {
  const peer = await connect(key, create);
  try {
    const answer = await fn(peer.request, peer);
    if (answer !== undefined && !answer.killed) await peer.stop();
    return answer;
  } finally {
    peer.kill();
  }
}
async function prepare(key) {
  const ownership = [
    "normal",
    "session",
    "turn",
    "idle",
    "worker",
    "late",
  ].includes(key)
    ? "direct"
    : "delegated";
  const options = { ownership, window_ms: key === "late" ? 0 : 240000 };
  return fresh(
    key,
    async (call, peer) => {
      const started = await call("interrupt_prepare", options);
      record(key, "dispatches", started.launch);
      const staged = writeDelivery(key, started.launch);
      if (key === "idle") return started;
      if (key === "active") {
        peer.kill();
        return { ...started, killed: true };
      }
      const pending = await call("interrupt_stage");
      assert.equal(pending.state, "pending");
      if (key !== "old") return started;
      const next = await call("interrupt_next", options);
      assert.deepEqual(next.launch.run, started.launch.run);
      assert.deepEqual(next.launch.occurrence, started.launch.occurrence);
      assert.notEqual(next.launch.attempt.id, started.launch.attempt.id);
      assert.notEqual(next.launch.id, started.launch.id);
      assert.notEqual(next.launch.session, started.launch.session);
      assert.notEqual(next.launch.turn, started.launch.turn);
      assert.deepEqual(read(resolve(folder(key), "reply")), staged.reply);
      await call("interrupt_stage");
      return next;
    },
    true,
  );
}
async function negative(key, started) {
  const prior = await fresh(key, (call) => call("recovered"));
  if (["changed", "pending"].includes(key))
    writeFileSync(
      resolve(folder(key), "delivery.txt"),
      "Edited after final formatting",
    );
  if (key === "pending")
    assert.equal(
      (await fresh(key, (call) => call("interrupt_status"))).state,
      "pending",
    );
  const detail = await fresh(key, (call) =>
    call("interrupt_resume", { window_ms: 999999 }),
  );
  const summary = await fresh(key, (call) => call("interrupt_summary"));
  const data = await fresh(key, async (call) => {
    const again = await call("interrupt_resume");
    assert.deepEqual(await call("interrupt_status"), again);
    assert.deepEqual(await call("interrupt_summary"), summary);
    assert.equal(
      await call("interrupt_prepare", { ownership: "direct" }, true),
      "already_launched",
    );
    assert.deepEqual(await call("interrupt_close"), detail);
    return { again, after: await call("recovered") };
  });
  const sample = {
    key,
    launch: started.launch,
    prior,
    detail,
    summary,
    ...data,
    dispatches: records(key, "dispatches").map((x) => x.id),
  };
  perturb(checkRefusal, sample, [
    [
      "refusal reason",
      (x) => {
        x.detail.refusal.missing = x.summary.refusal.missing = "idle";
      },
    ],
    [
      "operator action",
      (x) => {
        x.detail.refusal.action = x.summary.refusal.action = "";
      },
    ],
    ["dispatch count", (x) => x.dispatches.push(randomUUID())],
    ["refusal mutation", (x) => x.after.cursor++],
  ]);
}
async function accepted(key, initial) {
  const slot = resolve(folder(key), "delivery.txt");
  const before = await fresh(key, (call) => call("recovered"));
  assert.equal(before.bindings[0].submissions.length, 0);
  let receipt;
  if (key === "interrupted") {
    const peer = await connect(key);
    try {
      await peer.loseReply("interrupt_resume", { lose: true });
    } finally {
      peer.kill();
    }
  }
  // The caller has no response in the interrupted branch. Read the authenticated
  // provider cut in another process before allowing any second submission.
  const checkpoint = await fresh(key, async (call) => {
    if (key === "normal") receipt = (await call("interrupt_resume")).receipt;
    return {
      facts: await call("recovered"),
      cursor: await call("cursor"),
      local: await call("interrupt_status"),
    };
  });
  assert.equal(
    checkpoint.local.state,
    key === "normal" ? "accepted" : "submitting",
  );
  assert.equal(checkpoint.facts.bindings[0].submissions.length, 1);
  assert.ok(checkpoint.cursor.seq > before.cursor);
  assert.equal(hash(readFileSync(slot)), checkpoint.local.proof.artifact);
  if (key === "interrupted")
    writeFileSync(
      slot,
      "Caller lost reply before observing changed local bytes",
    );
  const committed = await fresh(key, async (call) => {
    const state = await call("interrupt_resume");
    assert.equal(state.state, "accepted");
    assert.deepEqual(await call("cursor"), checkpoint.cursor);
    assert.deepEqual(
      snapshot(await call("recovered")),
      snapshot(checkpoint.facts),
    );
    return state;
  });
  receipt ??= committed.receipt;
  assert.deepEqual(receipt, committed.receipt);
  assert.equal(checkpoint.local.proof.artifact, committed.proof.artifact);
  writeFileSync(slot, "Local drift following provider acceptance");
  const last = await fresh(key, async (call) => {
    const again = await call("interrupt_resume");
    assert.deepEqual(again, committed);
    const conflict = await call("interrupt_resume", { conflict: true }, true);
    const denied = await call("interrupt_resume", { principal: "owner" }, true);
    assert.deepEqual(await call("cursor"), checkpoint.cursor);
    assert.deepEqual(
      snapshot(await call("recovered")),
      snapshot(checkpoint.facts),
    );
    return { conflict, denied, replay: again.receipt };
  });
  return {
    launch: initial.launch,
    parentID: initial.parent,
    start: initial.start,
    events: { answered: committed.answered, released: committed.released },
    proof: committed.proof,
    receipt,
    ...last,
    original: checkpoint.facts.bindings[0],
    dispatches: records(key, "dispatches"),
    effects: records(key, "effects"),
  };
}

// Public serial parent supplement: four independent process sessions at
// successive durable cuts. Each action uses the provider's current head.
async function parentStory(key, trace) {
  const history = [];
  for (const step of ["close", ...serial]) {
    const cut = await fresh(key, async (call) => {
      if (step === "close") {
        trace.parentClose = await call("interrupt_close");
        const marker = await call("cursor");
        assert.deepEqual(await call("interrupt_close"), trace.parentClose);
        assert.deepEqual(await call("cursor"), marker);
      } else await call("interrupt_advance", { step });
      return await call("recovered");
    });
    history.push(cut);
  }
  trace.atClose = history[0].bindings[0];
  trace.parent = history.at(-1).bindings[0];
  for (const [n, snapshot] of history.entries()) {
    if (n) assert.ok(snapshot.cursor > history[n - 1].cursor);
    const row = snapshot.bindings[0];
    assert.equal(row.delivery.state, "completed");
    for (const [i, role] of ["integration", "retention", "cleanup"].entries()) {
      assert.equal(row.effects[role].ready, n === i, "serial readiness");
    }
    assert.deepEqual(
      row.delivery.submission,
      trace.atClose.delivery.submission,
    );
    for (const [i, role] of ["integration", "retention", "cleanup"].entries())
      assert.equal(!!row.effects[role].submission, i < n);
  }
  return history.at(-1);
}
async function capture(key, trace, final) {
  const file = path(key + ".cut"),
    anchor = path(key + ".anchor");
  const evidence = await fresh(key, async (call) => {
    const data = await call("evidence");
    assert.deepEqual(snapshot(await call("recovered")), snapshot(final));
    checkHistory(trace, data.document);
    const pin = await call("export", { path: file, anchor });
    assert.equal(pin.sha256, hash(readFileSync(file)));
    assert.equal(pin.anchor_sha256, hash(readFileSync(anchor)));
    return { pin, data, trace, final };
  });
  renameSync(file, path("relocated", key + ".cut"));
  save(path(key + ".comparison"), evidence);
}
async function replay(key) {
  const { pin, data, trace, final } = read(path(key + ".comparison"));
  const file = path("relocated", key + ".cut");
  const peer = await connect(key, false, { ...pin, file });
  try {
    const call = peer.request,
      offline = await call("evidence");
    assert.deepEqual(offline, data);
    assert.equal(final.cursor, offline.document.cursor);
    // Offline exposes immutable resources. Resolve each reference using the
    // API, including the rows used to build the live binding summary.
    for (const [field, resource] of Object.entries(trace.parent)) {
      if (resource?.id?.rev && resource?.body) {
        assert.deepEqual(
          await call("resource", { pin: resource.id }),
          resource,
          field,
        );
      }
    }
    assert.equal((await call("inspect")).cursor, pin.cut);
    for (const ref of [
      trace.receipt.value.submission,
      trace.receipt.value.audit,
      trace.parentClose.ack.value.submission,
    ])
      assert.deepEqual(
        await call("resource", { pin: ref }),
        offline.document.resources[ref.rev],
      );
    checkHistory(trace, offline.document);
    perturb((x) => checkHistory(x, offline.document), trace, [
      ["dispatch count", (x) => x.dispatches.push(x.launch)],
      ["external effect count", (x) => x.effects.push(x.effects[0])],
      [
        "writer release",
        (x) => {
          x.proof.release.writer_closed = false;
        },
      ],
      [
        "original receipt",
        (x) => {
          x.replay.transaction = randomUUID();
        },
      ],
      [
        "acceptance count",
        (x) => x.parent.submissions.push(x.parent.submissions[0]),
      ],
      [
        "successor",
        (x) => {
          x.parent.delivery.successor.id = x.parentID;
        },
      ],
    ]);
    const missing = structuredClone(offline.document);
    delete missing.resources[trace.receipt.value.submission.rev];
    assert.throws(
      () => checkHistory(trace, missing),
      (e) =>
        e.code === "ERR_ASSERTION" &&
        e.message.startsWith("missing durable row"),
    );
    assert.equal(await call("interrupt_resume", {}, true), "read_only");
    await peer.stop();
  } finally {
    peer.kill();
  }
}
async function main() {
  if (mode === "offline") {
    for (const name of successful) await replay(name);
    console.log("PASS relocated recovery evidence and negative controls");
    return;
  }
  assert.equal(mode, "live");
  mkdirSync(path("relocated"), { mode: 0o700 });
  for (const key of cases) {
    const original = await prepare(key);
    const id = original.launch.id;
    assert.ok(!actors.has(id));
    actors.add(id);
    assert.ok(original.launch.run.id && original.launch.attempt.rev);
    if (successful.has(key)) {
      const trace = await accepted(key, original);
      const final = await parentStory(key, trace);
      await capture(key, trace, final);
    } else await negative(key, original);
    console.log("PASS synthetic public case", key);
  }
}
main().catch((error) => {
  console.error(
    "supplement failed",
    error.code,
    error.message?.split("\n")[0].slice(0, 80),
    error.stack?.match(/recovery.mjs:\d+/g)?.slice(0, 4),
  );
  process.exitCode = 1;
});
