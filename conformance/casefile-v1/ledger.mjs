// Claims are joined by the served dispatch ID, never by hit order. An expected
// refusal, a database assertion and a wire refusal are different observations.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import assert from "node:assert/strict";
import { byMember } from "./calls.mjs";

const source = (name) => readFileSync(new URL(name, import.meta.url), "utf8");
const digest = (s) => createHash("sha256").update(s).digest("hex");
const raw = source("./effects.tsv");
const locked =
  "3f7487883296857c56a3ace06188ba6d534ccab395b71d8610fb9c65b19bc128";
const rights = source("./inventory.tsv")
  .trimEnd()
  .split("\n")
  .slice(1)
  .map((line) => line.split("\t"));
const labels = source("./witnesses.tsv")
  .trimEnd()
  .split("\n")
  .slice(1)
  .map((line) => line.split("\t"));
const catalog = JSON.parse(source("./members.json"));

// Single installations where an additional assertion after the command or a
// restarted read is mandatory. The synthetic officer and operator contexts are
// allocated by different commands. An operator import is never an HTTP call.
const registry = {
  reflect: [
    1,
    "public",
    "all installed descriptors returned in the reviewed order",
  ],
  provision: [
    1,
    "owner",
    "same input twice succeeds and changed title conflicts",
  ],
  list: [2, "owner", "exact set of two case identifiers after restart"],
  open: [
    2,
    "owner",
    "prior identity and generation match the retained resource",
  ],
};
const cut = {
  enroll: "unmanaged case crosses the observed head fence",
  "grant-worker":
    "second worker acquires a separate run for the same occurrence",
  "put-revision":
    "same case read at each returned revision, changed-key contrast preserves the head",
  history:
    "two historical entries survive the stale delete, then one tombstone",
  tombstone:
    "stale deletion conflicts, and replay has the original command and transaction",
  "register-blob":
    "duplicate bytes reproduce the original receipt, different bytes conflict",
  close: "closed receipt equality before and after the seal",
  seal: "positive sequence and the same transaction on repeat",
  status:
    "no publication before export; comparison with verified digests afterward",
  export: "publication digest and effect identity on replay",
  verify: "nothing published before export; published integrity check repeated",
  "authorize-run": "two authorized bindings on a common occurrence",
  "cancel-handoff": "owner cancellation replay returns the same response",
  "revoke-run": "one revocation receipt after expiry, repeated unchanged",
  expire:
    "a live claim refuses expiry, then the same request ends the eligible attempt exactly once",
};
const worker = {
  handoff: "reservation carries no role token and names the transfer",
  claim:
    "owner refused, assigned worker accepted, a fresh claim follows release",
  heartbeat: "new lease head and an identical repeat receipt",
  redeem:
    "sender refused, recipient received a new attempt, one receipt on retry",
  release: "ended identity equals the granted attempt",
};
const transfer = {
  "restore-status": [
    2,
    "owner",
    "read-only staged state agrees with the independently checked source identity and generation",
  ],
  activate: [
    2,
    "owner",
    "one increased generation and retained three-entry history on reopening",
  ],
  retire: [3, "owner", "same retirement receipt and retired source status"],
};
for (const [key, observation] of Object.entries(cut))
  transfer[key] = [1, "owner", observation];
for (const [key, observation] of Object.entries(worker))
  transfer[key] = [
    1,
    key === "redeem" || key === "release" ? "submitter" : "worker",
    observation,
  ];

export function definitions() {
  const data = raw
    .trimEnd()
    .split("\n")
    .slice(1)
    .map((x) => x.split("\t"));
  assert.equal(digest(raw), locked);
  assert.equal(data.length, rights.length);
  assert.deepEqual(
    data.map((x) => x[0]),
    catalog.operations.map((x) => x.name),
  );
  const assertions = new Map(
    labels.map(([key, , suite, test]) => [key, { suite, test }]),
  );
  return data.map(
    (
      [
        name,
        object,
        condition,
        expected,
        contrast,
        protectedReadBack,
        witness,
        ...tail
      ],
      i,
    ) => {
      assert.deepEqual(tail, []);
      assert(
        [
          name,
          object,
          condition,
          expected,
          contrast,
          protectedReadBack,
          witness,
        ].every((x) => x?.trim() === x && x.length > 0),
      );
      const [
        operation,
        requirement,
        profile,
        actor,
        mode,
        criteria,
        route,
        fields,
        guard,
      ] = rights[i];
      assert.equal(operation, name);
      assert(assertions.has(witness));
      const schema = catalog.operations[i];
      return {
        operation,
        requirement,
        criteria: criteria.split(","),
        profile,
        route,
        actor,
        object,
        condition,
        guard,
        effect:
          mode === "guarded"
            ? "receipt"
            : mode === "create"
              ? "registry"
              : "read",
        expected,
        contrast,
        protectedReadBack,
        witness,
        provider: assertions.get(witness),
        arguments: fields.split(" ").filter(Boolean),
        schema: {
          revision: schema.rev,
          input: schema.arguments,
          output: schema.response,
          policy: schema.guard,
        },
      };
    },
  );
}

// Bind observed functional principals to the public role inventory. Slots are
// synthetic fixture labels. This check makes no claim about untested grants.
const slotsByAuthority = new Map([
  ["public", ["public"]],
  ["authenticated principal", ["owner"]],
  ["visible cases", ["owner", "worker"]],
  ["visible case", ["owner", "worker"]],
  ["visible case, exact address and generation", ["owner", "worker"]],
  ["visible case, immutable subject", ["owner"]],
  ["owner", ["owner"]],
  ["source owner", ["owner"]],
  ["owner or named human", ["owner", "reviewer"]],
  ["recipient or owner", ["owner"]],
  ["worker", ["worker"]],
  ["parent worker", ["worker"]],
  ["original worker", ["worker"]],
  ["owner or participating worker", ["worker"]],
  ["named worker", ["worker", "submitter"]],
  ["assigned submitter", ["submitter"]],
  ["named submitter", ["submitter"]],
  ["eligible human", ["reviewer"]],
  ["answering human", ["reviewer"]],
]);

// Index the installed HTTP portion of the decision regressions separately
// from the packaged consumer's settlements and transfer controls.
const ownershipEffects = [
  [
    "authorize-run",
    "owner",
    "worker",
    "forbidden",
    "same task and previously unused run; the worker may not authorize its own run",
    "stored authorization identifies the named worker and occurrence",
  ],
  [
    "revoke-run",
    "owner",
    "owner",
    "stale-head",
    "cancelled reservation and old reservation head",
    "reloaded run is revoked by the owner",
  ],
  [
    "claim",
    "worker",
    "owner",
    "forbidden",
    "same authorization, empty head and request key",
    "single SQL lease identifies this worker and attempt",
  ],
  [
    "heartbeat",
    "worker",
    "worker",
    "stale-head",
    "renewal from the displaced holder",
    "new owner head and the same attempt",
  ],
  [
    "release",
    "submitter",
    "worker",
    "stale-head",
    "previous holder presents its displaced attempt",
    "receipt ends the recipient attempt and SQL lease is absent",
  ],
  [
    "handoff",
    "worker",
    "worker",
    "stale-head",
    "displaced holder presents the consumed head",
    "token-free reservation redeemed only by the named worker",
  ],
  [
    "redeem",
    "submitter",
    "submitter",
    "stale-head",
    "named recipient uses a cancelled offer",
    "single replacement lease and distinct attempt",
  ],
  [
    "cancel-handoff",
    "owner",
    "owner",
    "stale-head",
    "operator presents a consumed reservation",
    "second reservation cancelled and no lease remains",
  ],
  [
    "expire",
    "owner",
    "owner",
    "lease-live",
    "same command before and after PostgreSQL deadline",
    "original attempt ended with one journal event and one receipt",
  ],
];

const custody = "installed-custody";
const deadline = "installed-deadline";
const leaseOperations = (id) =>
  ownershipEffects.filter(([op]) => (op === "expire") === (id === deadline));

const decisionFixtures = [
  [
    "processes::native_edges_and_bindings_on_both_targets",
    ["native-bindings"],
    ["validate-definition", "publish-definition", "invoke-definition", "show"],
  ],
  [
    "continuation::stopped_request_cannot_launch_another_run",
    ["stopped-review"],
    ["decide-plan", "start-child", "case-recovery", "ready"],
  ],
  [
    "installed_case_and_revision_reads_preserve_state",
    ["catalog-and-pins"],
    [
      "reflect",
      "list",
      "open",
      "candidates",
      "ready",
      "show",
      "resolve-pin",
      "history",
    ],
  ],
  [
    "continuation::expired_original_stays_held",
    ["expired-hold"],
    ["case-recovery", "recover-start", "ready", "start-child"],
  ],
  [
    "generations::rejection_is_an_observed_answer_but_keeps_the_gate_closed",
    ["rejected-review"],
    ["owner-status", "close-occurrence", "ready"],
  ],
  [
    "failed_submission_approval_and_exact_commit_retest",
    ["submission-recovery"],
    ["complete", "proposal", "decision"],
  ],
  [
    "human_and_amendment_serial_orders",
    [
      "vote-true-true",
      "vote-true-false",
      "vote-false-true",
      "vote-false-false",
    ],
    ["decide-plan", "decision"],
  ],
  [
    "orders::dependency_serializes_with_submission",
    ["dependency-true", "dependency-false"],
    ["complete", "add-dependency"],
  ],
  [
    "orders::complete_competes_with_transfer_and_same_identity_turnover",
    [
      "movement-true-true",
      "movement-true-false",
      "movement-false-true",
      "movement-false-false",
    ],
    ["complete", "handoff", "release"],
  ],
  [
    "lease_effects::custody_changes_once_and_denials_preserve_the_cut",
    [custody],
    [...leaseOperations(custody).map((x) => x[0]), "expire"],
  ],
  [
    "lease_effects::live_expiry_refusal_preserves_the_key_until_deadline",
    [deadline],
    ["expire"],
  ],
  [
    "continuation::authorized_replacement",
    ["approved-replacement"],
    ["decide-plan", "case-recovery", "complete", "start-child"],
  ],
  [
    "continuation::normal_receipts",
    ["ordinary-receipts"],
    ["start-child", "recover-start", "case-recovery"],
  ],
];

// The locked queue order determines which request loses. Pin that request's
// typed error to the daemon's settlement, independently of transfer failures.
const losingCalls = {
  [custody]: [
    // The transfer fixture also refuses early expiry while the first
    // worker is live. That refusal is independent of the timed retry.
    ["owner", "expire", "lease-live"],
    ["worker", "heartbeat", "stale-head"],
    ["worker", "release", "stale-head"],
    ["worker", "handoff", "stale-head"],
    ["owner", "cancel-handoff", "stale-head"],
    ["submitter", "redeem", "stale-head"],
    ["owner", "revoke-run", "stale-head"],
  ],
  [deadline]: ["owner", "expire", "lease-live"],
  "stopped-review": [
    ["reviewer", "decide-plan", "stale-head"],
    ["worker", "start-child", "resource-conflict"],
  ],
  "catalog-and-pins": ["owner", "history", "unknown-head"],
  "expired-hold": ["worker", "start-child", "stale-acquisition"],
  "rejected-review": ["owner", "close-occurrence", "approval-required"],
  "vote-true-true": ["second", "decide-plan", "stale-base"],
  "vote-true-false": ["second", "decide-plan", "stale-base"],
  "vote-false-true": ["reviewer", "decide-plan", "stale-head"],
  "vote-false-false": ["reviewer", "decide-plan", "stale-head"],
  "dependency-true": ["submitter", "complete", "stale-head"],
  "dependency-false": ["owner", "add-dependency", "stale-head"],
  "movement-true-true": ["worker", "handoff", "run-ineligible"],
  "movement-false-true": ["worker", "release", "run-ineligible"],
  "movement-true-false": ["submitter", "complete", "stale-head"],
  "movement-false-false": ["submitter", "complete", "stale-head"],
};

function fixtureRecord(test, variants, operations) {
  const guards = variants.flatMap((variant) => {
    if (!Object.hasOwn(losingCalls, variant)) return [];
    const calls = losingCalls[variant];
    const entries = Array.isArray(calls[0]) ? calls : [calls];
    return entries.map(([actor, operation, code]) => {
      assert(operations.includes(operation) && catalog.refusals.includes(code));
      return { variant, actor, operation, code };
    });
  });
  // Three queue orders permit completion. Only those orders create and read
  // the linked immutable records, each followed by the same SQL snapshot.
  const decisionReads = variants
    .filter(
      (variant) => variant.startsWith("vote-") && variant !== "vote-true-false",
    )
    .map((variant) => ({
      variant,
      operations: ["outcome", "failed-submissions", "evidence", "audit"],
      wrongKind: 404,
      staleGeneration: "stale-generation",
      unchanged: true,
    }));
  const bindingChecks = variants.includes("native-bindings")
    ? ["issue-graph", "process"].map((target) => ({
        target,
        operation: "invoke-definition",
        actor: "owner",
        missingRequired: 400,
        refusalUnchanged: true,
        correctedSameKey: true,
        exactReplayUnchanged: true,
        dependencies: ["lint", "test"],
        createsRun: target === "process",
      }))
    : [];
  const replayChecks = variants
    .flatMap((variant) => {
      if (variant === "approved-replacement")
        return [
          {
            variant,
            operation: "decide-plan",
            actor: "reviewer",
            target: "held continuation request",
            refusedChange: "decision",
            protectedEffect:
              "same review and replacement invocation after terminal cleanup",
          },
        ];
      if (variant === "ordinary-receipts")
        return [
          {
            variant,
            operation: "start-child",
            actor: "worker",
            target: "parent occurrence and original child binding",
            refusedChange: "cycle",
            protectedEffect:
              "one child binding and original receipt after settlement and cleanup",
          },
        ];
      return [];
    })
    .map((row) => ({
      ...row,
      accepted: 200,
      rejected: 409,
      refusal: "request-conflict",
      replayedAfterCleanup: true,
      sqlUnchanged: true,
    }));
  const custodyChecks = variants
    .filter((v) => v === custody || v === deadline)
    .flatMap((variant) =>
      leaseOperations(variant).map(
        ([operation, actor, refusedActor, code, condition, readBack]) => {
          assert(operations.includes(operation));
          if (code !== "forbidden")
            assert(
              guards.some(
                (x) =>
                  x.variant === variant &&
                  x.operation === operation &&
                  x.actor === refusedActor &&
                  x.code === code,
              ),
            );
          return {
            variant,
            operation,
            actor,
            refusedActor,
            condition,
            readBack,
            accepted: 200,
            refused: code === "forbidden" ? 403 : 409,
            code,
            refusalSQLUnchanged: true,
            replaySQLUnchanged: true,
          };
        },
      ),
    );
  return {
    test,
    variants,
    operations,
    guards,
    decisionReads,
    bindingChecks,
    replayChecks,
    custodyChecks,
  };
}

export function decisionEffects(log, passed) {
  // Account for the whole process stream as well as each test section. A
  // second guard after the footer cannot be attributed to any passing test.
  const observed = log
    .split("\n")
    .filter((line) => line.startsWith("installed-"));
  const expected = decisionFixtures.flatMap((args) => {
    const { guards, variants, custodyChecks } = fixtureRecord(...args);
    return [
      ...variants.map((v) => "installed-decision " + v),
      ...custodyChecks.map(
        (row) => "installed-effect " + row.operation + " " + row.actor,
      ),
      ...guards.map(
        ({ operation, actor, code }) =>
          `installed-guard ${operation} ${actor} ${code}`,
      ),
    ];
  });
  assert.deepEqual(observed.sort(), expected.sort());
  return decisionFixtures.map(([test, variants, operations]) => {
    assert(passed.includes(test), test);
    const start = "---- " + test + " stdout ----\n";
    const sections = log.split(start);
    assert.equal(sections.length, 2, test);
    const block = sections[1].split(/\n---- |\nsuccesses:|\ntest result:/)[0];
    assert.deepEqual(
      block
        .split("\n")
        .filter((x) => x.startsWith("installed-decision "))
        .sort(),
      variants.map((v) => "installed-decision " + v).sort(),
      test,
    );
    const record = fixtureRecord(test, variants, operations);
    const markers = block.split("\n").filter((x) => x.startsWith("installed-"));
    let next = 0;
    for (const marker of markers.filter((x) =>
      x.startsWith("installed-decision "),
    )) {
      const name = marker.slice("installed-decision ".length);
      for (const guard of record.guards.filter((g) => g.variant === name)) {
        assert.equal(
          markers[next++],
          `installed-guard ${guard.operation} ${guard.actor} ${guard.code}`,
          name,
        );
      }
      for (const row of record.custodyChecks.filter(
        (x) => x.variant === name,
      )) {
        assert.equal(
          markers[next++],
          "installed-effect " + row.operation + " " + row.actor,
          name,
        );
      }
      assert.equal(markers[next++], marker, test);
    }
    assert.equal(next, markers.length);
    return record;
  });
}

export function checkDecisionEffects(signals) {
  assert.deepEqual(
    signals.decisionEffects,
    decisionFixtures.map((args) => fixtureRecord(...args)),
  );
  for (const [test] of decisionFixtures)
    assert(signals.casesRun.decisions.includes(test), test);
}

// A checked stage is a single installed exercise, not a union of requests
// from arbitrary stores. Names here are independent of declaration order.
// Each entry specifies which observation the consumer actually checks. The
// provider expectation and the restored-store denial remain separate fields.
const offline = {
  ready: "available work is matched to the selected task before the attempt",
  "resolve-pin": "immutable subject resolved against the selected revision",
  "submission-context":
    "attempt and assignment used by the submitting principal",
  "configure-policy":
    "policy revision used at the active head fence; work subsequently accepted under the installed plan",
  "propose-plan": "proposal read by its returned pin before the human decision",
  "decide-plan":
    "vote submitted against stored proposal and base; decision row checked in the exported history",
  complete: "same acknowledgement on retry and stable cursor after replay",
  submission: "submission revision, kind and body match the checked cut",
  evidence: "evidence revision, kind and body match the checked cut",
  outcome: "outcome revision, kind and body matched to the authenticated cut",
  proposal: "stored proposal supplies the base for the vote",
  decision: "decision revision, kind and body checked against the exported row",
  audit:
    "immutable audit revision, kind and content match the authenticated export",
  "failed-submissions":
    "revision and body of the failed record checked against the export; ordinary submission excluded",
  "evidence-authority":
    "authority read with the live export and verified offline",
  "case-evidence": "live cut checked against the disconnected reader",
  "process-checkpoint":
    "cursor compared across refused work, lost response and stable retry",
  "start-child": "child binding retained with the parent in the case cut",
  "case-recovery": "retained worker binding in the installed recovery view",
  "recover-start":
    "private worker recovery checked by the installed continuation fixture",
  "definition-profile":
    "consumer validates the advertised native surface before mounting",
  "validate-definition": "checked digest reused in the installed child binding",
  "publish-definition": "published revision pinned by the plan",
  "invoke-definition": "invocation pins retained in the workflow records",
  "process-result": "result projection for the invoked process",
};
const cycles = {
  "enable-guard": "dependency targets the owner and the waiting dependent",
  "seal-guard": "pending snapshot binds both hook runs and the human request",
  "answer-request":
    "request, cycle, reviewer and choice match the projected decision",
  "claim-observer": "claimed grant equals the acquisition used for the answer",
  "submit-observer":
    "recorded observation agrees with the settlement and decision",
  "close-occurrence":
    "closed owner and dependent state checked against the earlier blocked cut",
  "reopen-occurrence":
    "cycle two changes the request and hook runs; prior revisions survive",
  "owner-status":
    "blockers agree with recorded hook states after restart and relocation",
  "create-occurrence":
    "the retained dependency resolves to the two created occurrences",
  "add-dependency":
    "stored edge joins the exact prerequisite and dependent across cycles",
};

function storyProof(name, support) {
  if (Object.hasOwn(offline, name)) {
    assert.deepEqual(support.cuts, ["work 21 6", "normal 30 7", "held 34 8"]);
    assert.equal(support.failureCount, 21);
    return {
      suite: "offline",
      installation: 1,
      assertion: offline[name],
      cuts: support.cuts,
    };
  }
  if (Object.hasOwn(cycles, name)) {
    assert.equal(support.counts, 1);
    const branches = ["live/restarted", "authenticated relocation"].flatMap(
      (k) =>
        ["approval", "review", "exhaustion"].map(
          (s) => "PASS " + k + " published " + s,
        ),
    );
    assert.deepEqual(support.branches, branches);
    return {
      suite: "cycles",
      installation: 1,
      assertion: cycles[name],
      branches: support.branches,
    };
  }
  return null;
}

// The registry and transfer clients stop on the first projection mismatch.
// Do not move an acceptance on one installation to a different cut.
registry["guard-state"] = [
  1,
  "owner",
  "guard projection after enrollment, before policy setup",
];
transfer["candidates"] = [
  1,
  "worker",
  "unassigned worker cannot see the freshly enrolled case",
];
transfer["show"] = [
  1,
  "owner",
  "same revision on reread after rejected update and stale deletion",
];

function proofFor(row, successes, checked, support) {
  const scope = checked ?? storyProof(row.operation, support);
  if (!scope) return null;
  const hit = successes.find(
    (x) =>
      x.suite === scope.suite &&
      x.installation === scope.installation &&
      (!scope.slot || x.slot === scope.slot),
  );
  if (!hit) return null;
  // Keep the SQL proof under its own fixture, including all queue orders.
  // Slot equality is functional role equality, never a cross-store actor ID.
  const fixtures = [];
  for (const fixture of support.decisionEffects) {
    for (const check of [
      ...fixture.custodyChecks,
      ...fixture.replayChecks,
      ...fixture.bindingChecks,
    ]) {
      if (check.operation !== row.operation) continue;
      assert.equal(check.actor, hit.slot, row.operation);
      fixtures.push({ test: fixture.test, ...check });
    }
    for (const check of fixture.decisionReads) {
      if (check.operations.includes(row.operation))
        fixtures.push({ test: fixture.test, ...check });
    }
  }
  return {
    kind: {
      read: "visibility and projection",
      registry: "registry restart",
      receipt: "receipt and state",
    }[row.effect],
    ...scope,
    slot: hit.slot,
    effect: hit.effect,
    status: hit.status,
    installationRole: row.actor,
    installedFixtures: fixtures,
  };
}

export function ledger(sample) {
  return definitions().map((row) => {
    const name = row.operation;
    const phases = byMember(sample.calls, name);
    const successes = [],
      refusals = [];
    for (const phase of phases) {
      for (const observation of phase.observed) {
        const point = {
          suite: phase.suite,
          installation: phase.installation,
          ...observation,
        };
        if (point.status === 200) {
          assert.equal(point.effect, row.effect, name);
          assert(slotsByAuthority.get(row.actor)?.includes(point.slot), name);
          successes.push(point);
        } else refusals.push(point);
      }
    }
    const installedContrast = sample.support.contrasts.find(
      (x) => x.name === name,
    );
    assert(installedContrast, name);
    // Malformed requests stop before dispatch. Only typed refusals have a service actor.
    if (installedContrast.status === 409)
      assert(
        refusals.some(
          (x) =>
            x.suite === "transfer" &&
            x.installation === 2 &&
            x.slot === "owner" &&
            x.status === 409 &&
            x.code === installedContrast.code &&
            x.effect === "guard",
        ),
        name,
      );
    const required = Object.hasOwn(registry, name)
      ? registry[name]
      : Object.hasOwn(transfer, name)
        ? transfer[name]
        : undefined;
    const suite = registry[name] ? "registry" : "transfer";
    let checked = null;
    if (required) {
      const [installation, slot, assertion] = required;
      assert(
        successes.some(
          (x) =>
            x.suite === suite &&
            x.installation === installation &&
            x.slot === slot,
        ),
        name,
      );
      checked = { suite, installation, slot, assertion };
    }
    const provider =
      sample.support.casesRun[row.provider.suite]?.includes(
        row.provider.test,
      ) ?? false;
    const localPair = [
      "provision",
      "put-revision",
      "tombstone",
      "register-blob",
      "expire",
    ].includes(name);
    if (localPair)
      assert(
        refusals.some(
          (x) =>
            x.slot === "owner" && x.suite === suite && x.installation === 1,
        ),
        name,
      );
    const readBack = proofFor(row, successes, checked, sample.support);
    if (readBack) {
      readBack.contrast =
        installedContrast.status === 409
          ? "typed refusal on restored case"
          : "invalid input before dispatch";
    }
    const corroborated =
      provider &&
      readBack &&
      installedContrast.transaction === false &&
      installedContrast.guardState === "equal" &&
      installedContrast.evidence === "equal" &&
      installedContrast.history === "equal" &&
      (installedContrast.status === 400 ||
        (installedContrast.status === 409 &&
          catalog.refusals.includes(installedContrast.code)));
    return {
      ...row,
      installedContrast: {
        ...installedContrast,
        declared:
          installedContrast.status === 400
            ? null
            : catalog.refusals.includes(installedContrast.code),
        installation: 2,
        suite: "transfer",
        subject:
          installedContrast.status === 409
            ? "synthetic owner after activation"
            : "schema rejection before dispatch",
      },
      positive: {
        status: successes.length ? "observed" : "unexecuted",
        settlements: successes,
      },
      refusal: {
        status: refusals.length ? "observed" : "unexecuted",
        settlements: refusals,
      },
      observation: checked,
      providerResult: provider ? "passed" : "unobserved",
      installedCustody:
        sample.support.decisionEffects
          .flatMap((x) => x.custodyChecks)
          .find((x) => x.operation === name) ?? null,
      installedDecisionTests: sample.support.decisionEffects
        .filter(
          (item) =>
            item.operations.includes(name) ||
            item.decisionReads.some((read) => read.operations.includes(name)),
        )
        .map((item) => item.test),
      localPair: localPair
        ? { suite, installation: 1, result: row.protectedReadBack }
        : null,
      readBack,
      qualification: corroborated ? "observed" : "missing",
    };
  });
}

export function checkLedger(run) {
  checkDecisionEffects(run.support);
  const rebuilt = ledger(run);
  assert.deepEqual(run.checks, rebuilt);
  assert.equal(new Set(run.checks.map((x) => x.requirement)).size, 65);
  const tests = new Set(run.expectedAssertions.map((x) => x[0]));
  assert(run.checks.every((x) => tests.has(x.witness)));
  assert(
    run.checks.every(
      (x) => x.positive.settlements.length && x.providerResult === "passed",
    ),
  );
}

// Derive the native result independently of the opt-in comparison. A
// malformed ledger is rejected; a valid but incomplete one cannot qualify.
export function verdict(rows, mode, signals) {
  const required = definitions();
  assert(["focus", "public", "paired"].includes(mode));
  assert.deepEqual(
    rows.map((x) => [x.requirement, x.operation]),
    required.map((x) => [x.requirement, x.operation]),
  );
  const missing = rows
    .filter(
      (x) =>
        x.qualification !== "observed" ||
        !x.readBack?.assertion ||
        x.readBack.status !== 200 ||
        !x.positive.settlements.some(
          (point) =>
            point.suite === x.readBack.suite &&
            point.installation === x.readBack.installation &&
            point.slot === x.readBack.slot &&
            point.effect === x.effect &&
            point.status === 200,
        ) ||
        x.providerResult !== "passed",
    )
    .map((x) => x.requirement);
  // A profile declaration is not an invocation. Only count rows with
  // checked effects in the native inventory. Grammar tags have no HTTP rows.
  const groups = [...new Set(required.map((row) => row.profile))].map(
    (profile) => {
      const members = rows.filter((row) => row.profile === profile);
      const observed = members.filter(
        (row) => !missing.includes(row.requirement),
      ).length;
      return { profile, required: members.length, observed };
    },
  );
  const native =
    missing.length === 0 &&
    groups.every((g) => g.required > 0 && g.observed === g.required);
  const compared =
    mode === "paired" &&
    signals.exact?.verified === true &&
    signals.exact?.work === true &&
    signals.exact?.restarted === 3 &&
    signals.exact?.relocated === 3 &&
    signals.exact?.controls === 12 &&
    signals.exact?.external?.attempts === 5 &&
    signals.exact?.external?.admitted === false;
  const qualified = native && compared;
  return {
    missing,
    groups,
    native,
    compared,
    proposal: {
      qualified,
      coreCredit: 0,
      disposition: qualified ? "qualified" : "hold",
    },
  };
}
