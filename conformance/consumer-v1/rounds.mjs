import assert from "node:assert/strict";
import { writeFileSync, mkdirSync, renameSync } from "node:fs";
import { resolve } from "node:path";
import { session } from "./session.mjs";
import {
  hash,
  read,
  verify,
  localStory,
  publicStory,
} from "./round-inputs.mjs";
import { mountStory, digest } from "./work.mjs";

const [driver, publicInputs, work, phase] = process.argv.slice(2);
const directory = process.env.CYCLE_INPUTS;
process.umask(0o077);
const at = (...path) => resolve(work, ...path);
const selectors = ["approval", "review", "exhaustion"];
const checkInputs = () => {
  if (directory) verify(driver, directory);
};
const write = (file, value) =>
  writeFileSync(file, JSON.stringify(value), { mode: 0o600, flag: "wx" });

async function operate(driver, inputs, locator, mode, fn) {
  const peer = session(driver, inputs, {}, 45000);
  try {
    const request = peer.request;
    const call = async (op, args = {}, negative = false) => {
      try {
        return await request(op, args, negative);
      } catch (e) {
        throw new Error(`${op} failed`, { cause: e });
      }
    };
    await call("probe");
    const opened = await call("open", { locator, mode });
    const out = await fn(call, opened, peer.pid);
    await peer.stop();
    return out;
  } finally {
    peer.kill();
  }
}
async function deliver({ story, call, artifacts }, guard, failing = false) {
  const run = guard.state.review.run.id;
  const element = story.names.review_step;
  const jobs = await call("ready", { run, element });
  assert.equal(jobs.occurrences.length, 1);
  const task = jobs.occurrences[0];
  const lease = await call("claim", {
    run,
    element,
    occurrence: task.occurrence,
    actor: process.env.STORY_ACTOR,
  });
  const declared = artifacts.review.accepts;
  const fields = Object.keys(declared).filter((key) => key !== "subject");
  assert.equal(fields.length, 1);
  const outputs = { [fields[0]]: story.fixture.review.verdict };
  if (Object.hasOwn(declared, "subject"))
    outputs.subject = guard.state.consumer_subject;
  const packet = failing
    ? { kind: "fail", reason: story.fixture.review.failure_reason }
    : {
        kind: "complete",
        outputs,
        result: { verdict: story.fixture.review.verdict },
      };
  const command = {
    ...lease,
    actor: process.env.STORY_ACTOR,
    element,
    ...packet,
    result_digest: digest(packet),
  };
  const reply = await call("submit", command);
  const recorded = await call("outcome", { run });
  const marker = await call("cursor");
  const replay = await call("submit", command);
  assert.deepEqual(replay.ack, reply.ack);
  assert.equal(replay.replayed, true);
  assert.deepEqual(await call("cursor"), marker);
  const replayed = await call("outcome", { run });
  assert.deepEqual(replayed, recorded);
  const after = await call("ready", { run, element });
  assert.deepEqual(after.occurrences, []);
  if (failing) {
    const verdict = await call(
      "claim",
      {
        run,
        element,
        occurrence: task.occurrence,
        actor: process.env.STORY_ACTOR,
      },
      true,
    );
    assert.deepEqual(await call("cursor"), marker);
    return { lease, reply, recorded, packet, refused: verdict };
  }
  return { lease, reply, recorded, packet };
}
async function observe(ctx, guard) {
  const { call } = ctx;
  const id = guard.guard.id;
  const request = guard.state.request;
  const decision = await call("answer", {
    guard: id,
    request: request.id,
    choice: ctx.story.fixture.human.choice,
  });
  const auth = { guard: id, request, decision: decision.state.decision };
  const denied = await call(
    "claim_observer",
    { ...auth, principal: "owner" },
    true,
  );
  const claimed = await call("claim_observer", auth);
  const submission = {
    guard: id,
    request,
    grant: claimed.state.grant,
    result: claimed.result,
  };
  const settled = await call("submit_observer", submission);
  return { decision, claimed, settled, denied };
}
async function runPair(options, route) {
  const { tag, story, inputs } = options;
  const key = `${tag}-${route}`;
  const locator = at(key + ".locator");
  const planOwner = story.names.owner;
  const original = await operate(
    driver,
    inputs,
    locator,
    "create",
    async (call, opened, pid) => {
      const { registry, mounts } = await mountStory(
        call,
        inputs,
        story.edition,
        opened.profile,
        story,
      );
      const shared = mounts.find((m) => m.alias === "checks");
      const review = await call("describe", {
        definition: shared.definition,
        process: story.names.review_process,
        element: story.names.review_step,
      });
      const approval = await call("describe", {
        definition: shared.definition,
        process: story.names.approval_process,
        element: story.names.approval_step,
      });
      assert.equal(review.digest, shared.digest);
      assert.equal(approval.digest, shared.digest);
      const installed = await call("create_owner", story.owner);
      assert.deepEqual(installed.plan, registry.a);
      const get = async () =>
        (await call("owner", { owner: planOwner })).details;
      const ctx = { story, call, artifacts: { review, approval } };
      const initial = await call("enable_guard", {
        owner: installed.owner,
        dependent: installed.dependent,
      });
      const guard = initial.guard.id;
      const a = await call("seal_guard", { guard, plan: installed.plan_pin });
      const voteA = await observe(ctx, a);
      const resultA = await deliver(ctx, a);
      const closed = await call("close_occurrence", { guard });
      const prior = await get();
      const update = await call("install_edition", {
        id: "revision-b",
        edition: "b",
      });
      const b = await call("reopen_occurrence", { guard, plan: update.plan });
      const pending = await get();
      async function refuse(op, input) {
        const before = await call("cursor");
        const refusal = await call(op, input, true);
        const after = await call("cursor");
        assert.deepEqual(after, before);
        return { refusal, before, after };
      }
      const initialClose = await refuse("close_occurrence", { guard });
      const stale = await refuse("answer", {
        guard,
        request: b.state.request.id,
        cycle: a.state.cycle,
        choice: story.fixture.human.choice,
      });
      const intact = await get();
      assert.deepEqual(intact, pending);
      const first =
        route === "approval" ? await deliver(ctx, b) : await observe(ctx, b);
      const waiting = await get();
      const refused = await refuse("close_occurrence", { guard });
      const second =
        route === "approval"
          ? await observe(ctx, b)
          : await deliver(ctx, b, route === "exhaustion");
      const resultB = route === "approval" ? first : second;
      const voteB = route === "approval" ? second : first;
      const finish =
        route === "exhaustion"
          ? await refuse("close_occurrence", { guard })
          : await call("close_occurrence", { guard });
      const final = await get();
      const afterA = await call("record", { pin: closed.guard });
      assert.deepEqual(afterA.body, closed.state);
      const marker = await call("inspect");
      const evidence = await call("evidence");
      assert.deepEqual(evidence.document.heads, marker.heads);
      const out = at("portable", key + ".signed");
      const anchor = at("anchors", key + ".json");
      const exported = await call("export", { path: out, anchor });
      const moved = at("moved", key + ".cut");
      renameSync(out, moved);
      return {
        route,
        pid,
        opened,
        installed,
        update,
        prior,
        pending,
        stale,
        intact,
        a,
        b,
        initialClose,
        waiting,
        refused,
        resultA,
        resultB,
        voteA,
        voteB,
        finish,
        final,
        marker,
        evidence,
        exported,
        shared,
        review,
        approval,
      };
    },
  );
  const restarted = await operate(
    driver,
    inputs,
    locator,
    "live",
    async (call, opened, pid) => {
      const facts = await call("evidence");
      const status = (await call("owner", { owner: planOwner })).details;
      assert.deepEqual(status, original.final);
      assert.deepEqual(facts, original.evidence);
      assert.notEqual(pid, original.pid);
      return { pid, opened, facts, status };
    },
  );
  write(at(key + ".baseline"), { original, restarted });
  console.log("PASS live/restarted", tag, route);
}
function prove(r, story, doc, status) {
  const { owner, dependent, review_step, approval_step } = story.names;
  function body(pin) {
    const record = doc.resources[pin.rev];
    assert.deepEqual(record.id, pin);
    return record.body;
  }
  assert.ok(doc.resources[r.prior.guard.rev], "prior guard present");
  assert.deepEqual(body(r.prior.guard), r.prior.state);
  assert.deepEqual(body(status.guard), status.state);
  assert.deepEqual(r.pending.blockers, ["answer", "approval", "review"]);
  assert.equal(r.stale.refusal, "stale-subject", "expired subject");
  assert.equal(r.initialClose.refusal, "approval-required");
  assert.deepEqual(r.pending, r.intact);
  const humanFirst = r.route !== "approval";
  assert.deepEqual(
    r.waiting.blockers,
    humanFirst ? ["review"] : ["answer", "approval"],
    "pending hooks",
  );
  assert.equal(
    r.refused.refusal,
    humanFirst ? "hook-incomplete" : "approval-required",
  );
  assert.equal(r.waiting.dependent.body.state, "waiting");
  assert.notEqual(
    r.prior.state.consumer_subject,
    status.state.consumer_subject,
  );
  assert.notEqual(r.prior.state.request.id, status.state.request.id);
  assert.notEqual(
    r.prior.state.review.run.id,
    status.state.review.run.id,
    "review generation",
  );
  assert.notEqual(
    r.prior.state.approval.run.id,
    status.state.approval.run.id,
    "approval generation",
  );
  const edge = body(r.installed.dependency);
  assert.equal(edge.prerequisite, owner);
  assert.equal(edge.dependent, dependent);
  for (const [index, view, work, vote] of [
    [1, r.prior, r.resultA, r.voteA],
    [2, status, r.resultB, r.voteB],
  ]) {
    const g = view.state;
    const source = body(g.binding.plan_pin);
    assert.equal(hash(source.source), g.consumer_subject);
    assert.equal(body(g.plan).mounted_plan.source, source.source);
    assert.equal(g.cycle, index);
    assert.deepEqual(view.dependent.body.dependencies, [
      r.installed.dependency,
    ]);
    assert.equal(view.owner.body.gate, view.guard.id);
    assert.equal(g.owner.id, owner);
    assert.equal(g.dependent.id, dependent);
    assert.equal(g.reviewer, story.fixture.actors.human ?? "reviewer");
    const request = body(g.request),
      decision = body(g.decision),
      receipt = body(g.observation);
    assert.deepEqual(request.binding, g.binding);
    assert.deepEqual(decision.request, g.request, "decision request");
    assert.equal(request.reviewer, g.reviewer);
    assert.equal(decision.actor, g.reviewer);
    assert.equal(decision.choice, story.fixture.human.choice);
    assert.equal(vote.denied, "forbidden");
    assert.deepEqual(receipt.submission.context, decision.context);
    assert.deepEqual(receipt.acquisition, g.grant);
    assert.equal(receipt.actor, g.reviewer);
    const fields = {
      subject: g.consumer_subject,
      request: g.request.id,
      actor: g.reviewer,
      choice: decision.choice,
    };
    assert.deepEqual(receipt.projected, fields);
    for (const fact of [request, decision, decision.context]) {
      assert.equal(fact.consumer_subject, g.consumer_subject);
      assert.equal(fact.cycle, index);
      assert.deepEqual(fact.plan, g.plan);
    }
    for (const [hook, step] of [
      ["approval", approval_step],
      ["review", review_step],
    ]) {
      const link = g[hook],
        invocation = body(link.invocation),
        run = view.runs[hook].body;
      assert.deepEqual(invocation.run, link.run);
      assert.equal(
        invocation.definition.id + "@" + invocation.definition.rev,
        r.shared.definition,
      );
      assert.equal(invocation.caller, "owner");
      assert.equal(invocation.subject, owner);
      assert.equal(invocation.hook, hook);
      assert.equal(invocation.selector, story.names[hook + "_process"]);
      assert.equal(invocation.parameters.subject, g.consumer_subject);
      assert.equal(invocation.consumer_subject, g.consumer_subject);
      assert.equal(invocation.cycle, index);
      assert.deepEqual(invocation.plan, g.plan);
      assert.deepEqual(invocation.approved, g.active);
      assert.equal(invocation.source.digest, r.shared.digest);
      assert.equal(run.invocation, link.invocation.id);
      const attempts = run.steps[step].attempts;
      assert.equal(attempts.length, 1);
      const [attempt] = attempts,
        record = body(attempt.submission);
      assert.equal(record.digest, attempt.digest);
      assert.equal(record.dispatch.step, step);
      assert.equal(record.dispatch.invocation, link.invocation.id);
      assert.equal(record.dispatch.run, link.run.id);
      assert.equal(record.dispatch.selector, invocation.selector);
      assert.deepEqual(record.dispatch.plan, g.plan);
      assert.equal(record.dispatch.consumer_subject, g.consumer_subject);
      if (hook === "approval") {
        assert.deepEqual(attempt.attempt, g.grant);
        assert.deepEqual(attempt.submission, g.observation);
        assert.deepEqual(decision.context.producer, record.dispatch);
        assert.deepEqual(
          decision.context.occurrence,
          link.steps[step].occurrence,
        );
      } else {
        const lease = body(attempt.attempt);
        assert.deepEqual(lease.occurrence, link.steps[step].occurrence);
        assert.deepEqual(lease.dispatch, record.dispatch);
        assert.equal(lease.actor, lease.worker);
        assert.notEqual(lease.actor, g.reviewer);
        assert.equal(lease.actor, record.worker);
        const ack = work.reply.ack;
        assert.equal(ack.attempt, attempt.attempt.id);
        assert.deepEqual(ack.submission, attempt.submission);
        assert.equal(ack.occurrence, lease.occurrence.id);
        assert.equal(ack.run, link.run.id);
        if (work.packet.kind === "fail") {
          assert.equal(attempt.verdict, "failed");
          assert.equal(ack.reason, story.fixture.review.failure_reason);
          assert.equal(work.recorded.evidence[0].ack.reason, ack.reason);
          assert.equal(work.recorded.terminal, true);
          assert.equal(work.recorded.success, false);
          assert.equal(work.recorded.evidence[0].typed_result, null);
          assert.equal(work.recorded.evidence[0].outputs, null);
          assert.equal(work.refused, "occurrence-closed");
          assert.equal(record.projected, undefined);
          assert.deepEqual(run.outputs, {});
          assert.equal(view.states.review, "exhausted");
          assert.equal(r.finish.refusal, "hook-incomplete", "failed closure");
          assert.equal(view.dependent.body.state, "waiting");
          assert.equal(view.owner.body.state, "guarded");
          assert.deepEqual(view.blockers, ["review"]);
          continue;
        }
        assert.equal(attempt.verdict, "passed");
        assert.deepEqual(record.projected, work.packet.outputs);
      }
      const expected = hook === "approval" ? fields : work.packet.outputs;
      assert.equal(view.states[hook], "completed");
      assert.deepEqual(
        Object.keys(run.outputs).sort(),
        Object.keys(expected).sort(),
      );
      for (const [key, value] of Object.entries(expected)) {
        const output = run.outputs[key];
        assert.deepEqual(output.producer, record.dispatch);
        assert.deepEqual(output.attempt, attempt.attempt);
        assert.deepEqual(output.submission, attempt.submission);
        assert.equal(output.digest, attempt.digest, "output digest");
        assert.equal(output.value, value);
      }
    }
    if (g.state === "closed") {
      assert.deepEqual(body(g.closure).decision, g.decision);
      assert.equal(view.dependent.body.state, "open");
      assert.equal(view.owner.body.state, "completed");
    } else assert.equal(r.route, "exhaustion");
  }
}
// Change one fact on a fresh copy. A TypeError or a different assertion fails the test.
function challenge(r, story) {
  const exercise = (diagnostic, change) => {
    const sample = structuredClone(r);
    const doc = sample.evidence.document;
    change(sample, doc.resources, sample.final.state);
    assert.throws(
      () => prove(sample, story, doc, sample.final),
      (e) => e.code === "ERR_ASSERTION" && e.message.startsWith(diagnostic),
    );
  };
  for (const hook of ["approval", "review"]) {
    exercise(hook + " generation", (sample, rows, g) => {
      g[hook].run = sample.prior.state[hook].run;
      rows[sample.final.guard.rev].body = g;
    });
  }
  exercise("expired subject", (sample) => {
    sample.stale.refusal = null;
  });
  exercise("decision request", (sample, rows, g) => {
    rows[g.decision.rev].body.request = sample.prior.state.request;
  });
  exercise("output digest", (sample) => {
    sample.final.runs.approval.body.outputs.subject.digest = null;
  });
  exercise("pending hooks", (sample) => {
    sample.waiting.blockers = [];
  });
  exercise("prior guard present", (sample, rows) => {
    delete rows[sample.prior.guard.rev];
  });
  if (r.route === "exhaustion")
    exercise("failed closure", (sample) => {
      sample.finish.refusal = null;
    });
}
async function replay({ tag, story, inputs }, route) {
  const key = tag + "-" + route;
  const { original: r, restarted } = read(at(key + ".baseline"));
  const file = at("moved", key + ".cut");
  const env = {
    STORY_ANCHOR: at("anchors", key + ".json"),
    STORY_ANCHOR_SHA256: r.exported.anchor_sha256,
  };
  const peer = session(driver, inputs, env, 60000, file);
  try {
    const call = peer.request;
    await call("probe");
    const opened = await call("open", {
      mode: "offline",
      read_only: true,
      locator: file,
      store: r.exported.store,
    });
    assert.equal(opened.read_only, true);
    assert.notEqual(peer.pid, restarted.pid);
    const facts = await call("evidence");
    const status = await call("owner", { owner: story.names.owner });
    assert.deepEqual(facts, r.evidence);
    assert.deepEqual(status, r.final);
    assert.deepEqual(await call("inspect"), r.marker);
    prove(r, story, r.evidence.document, r.final);
    prove(r, story, restarted.facts.document, restarted.status);
    prove(r, story, facts.document, status);
    challenge(r, story);
    await peer.stop();
    console.log("PASS authenticated relocation", tag, route);
  } finally {
    peer.kill();
  }
}
async function main() {
  checkInputs();
  const profiles = [
    {
      tag: "published",
      inputs: publicInputs,
      story: publicStory(publicInputs),
    },
  ];
  if (directory) {
    const story = localStory(driver, directory);
    profiles[0].story.fixture.actors.human = story.fixture.actors.human;
    profiles.push({ tag: "local", inputs: directory, story });
  }
  if (phase === "live")
    for (const folder of ["portable", "anchors", "moved"])
      mkdirSync(at(folder), { mode: 0o700 });
  for (const opts of profiles)
    for (const route of selectors) {
      try {
        if (phase === "live") await runPair(opts, route);
        else await replay(opts, route);
      } finally {
        checkInputs();
      }
    }
}
main().catch((e) => {
  console.error(
    "case run failed",
    e.message?.match(/^[a-z_]+ failed$/)?.[0],
    e.cause?.message?.match(/^[a-z_]+ [a-z_-]+/)?.[0],
    e.stack
      ?.match(/(?:rounds|round-inputs|session|work)\.mjs:\d+/g)
      ?.slice(0, 4),
  );
  process.exitCode = 1;
});
