// Consistency audit of the redacted machine projection. A projection does not
// replace the installed tests, run-owned observations or the private corpus.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve } from "node:path";
import { boundaries, contractRow } from "./boundary.mjs";
import {
  checkDecisionEffects,
  definitions,
  ledger,
  verdict,
} from "./ledger.mjs";
import { checkGeneration } from "./generation.mjs";
import { byMember, validateCalls } from "./calls.mjs";
const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8");
const table = (name) =>
  read(name)
    .trimEnd()
    .split("\n")
    .slice(1)
    .map((line) => line.split("\t"));
const facts = table("inventory.tsv");
const targets = table("witnesses.tsv");
const pins = JSON.parse(read("members.json"));

// Rebuild the phase feeds from the links. The same caller may appear again on
// a new installation. Neither the operation nor the slot alone identifies it.
export function recover(links, mode) {
  const suite = { registry: [[], []], transfer: [[], [], []] };
  Object.assign(suite, { offline: [[]], cycles: [[]], recovery: [[]] });
  for (const row of links) {
    for (const call of row.http) {
      const store = suite[call.suite]?.[call.installation - 1];
      assert(store && Number.isSafeInteger(call.installation));
      store.push({
        name: row.operation,
        accepted: call.http200,
        conflicts: call.http409,
        observed: call.observed,
      });
    }
  }
  for (const sequence of Object.values(suite))
    for (const server of sequence)
      server.sort((a, b) => a.name.localeCompare(b.name));
  validateCalls(suite, mode);
  return suite;
}

export function audit(item) {
  const mode = item.selection;
  assert(["focus", "public", "paired"].includes(mode));
  assert.equal(item.format, 1);
  assert.equal(item.coreCredit, 0);
  assert.equal(item.draftComparison.externalCredit, 0);
  assert.equal(item.nativeGate.externalCertificationRequired, false);
  assert.equal(item.nativeGate.selection, mode);
  assert.equal(item.nativeGate.requiresPairedObservations, true);
  assert.equal(item.observed, "installed exercise passed");
  assert.equal(
    item.external,
    mode === "paired" ? "not admitted" : "unobserved",
  );
  assert.equal(
    item.privateInputs,
    mode === "paired" ? "pinned" : "unavailable",
  );
  const comparison =
    mode === "paired"
      ? {
          invocations: 5,
          integrityPassed: 5,
          admissionFailed: 5,
          originalExit: 1,
          downstream: "not reached",
        }
      : null;
  assert.deepEqual(item.draftComparison.observations, comparison);
  if (mode === "paired")
    assert.equal(item.signals.exact.external.admitted, false);
  else assert.equal(item.signals.exact, undefined);
  assert.deepEqual(item.boundaries, boundaries());
  assert.equal(item.caseLedger.version, 1);
  assert.equal(item.links.length, pins.operations.length);
  assert.deepEqual(
    item.caseLedger.requirementOrder,
    definitions().map((x) => x.requirement),
  );
  const streams = recover(item.links, mode);
  const tests = targets.map(
    ([id, criteria, suite, assertion, expected, contrast]) => ({
      id,
      criteria,
      suite,
      assertion,
      expected,
      contrast,
      result: item.signals.casesRun[suite]?.includes(assertion)
        ? "passed"
        : "unobserved",
    }),
  );
  assert.deepEqual(item.tests, tests);
  for (const row of tests) {
    assert.equal(row.result, "passed", row.id);
  }
  checkDecisionEffects(item.signals);
  checkGeneration(item.signals.contrasts);
  const checks = ledger({ calls: streams, support: item.signals });
  assert.deepEqual(item.caseLedger.cases, checks);
  const gate = verdict(checks, mode, item.signals);
  assert.equal(item.qualified, gate.proposal.qualified);
  assert.equal(item.disposition, gate.proposal.disposition);
  assert.equal(item.nativeGate.status, gate.native ? "qualified" : "held");
  assert.deepEqual(item.nativeGate.missing, gate.missing);
  assert.deepEqual(item.nativeGate.profiles, gate.groups);
  assert.equal(item.nativeGate.comparisonObserved, gate.compared);
  assert.deepEqual(item.caseLedger.missing, gate.missing);
  assert.equal(
    item.caseLedger.perMemberDecision,
    gate.native ? "observed" : "incomplete",
  );
  assert.equal(
    item.requirements,
    gate.native
      ? "native observations complete"
      : "incomplete per-member runtime observations",
  );
  for (const [i, row] of item.links.entries()) {
    assert.deepEqual(
      [
        row.operation,
        row.requirement,
        row.profile,
        row.actor,
        row.mode,
        row.criteria,
        row.route,
        row.fields,
        row.guard,
        row.want,
        row.denial,
        row.family,
      ],
      facts[i],
    );
    assert.deepEqual(row.contract, contractRow(row.requirement));
    assert.deepEqual(row.installed, pins.declarations[i]);
    assert.deepEqual(row.http, byMember(streams, row.operation));
    assert.equal(
      row.dispatch,
      row.http.some((x) => x.http200 > 0) ? "settled" : "unattributed",
    );
    assert.equal(row.credit, checks[i].qualification);
    assert.equal(row.denialPaired, Boolean(checks[i].localPair));
  }
  const positive = checks.filter((x) => x.positive.settlements.length).length;
  const negative = checks.filter((x) => x.refusal.settlements.length).length;
  const paired = checks.filter((x) => x.readBack).length;
  assert.equal(item.settledMembers, positive);
  assert.equal(item.caseLedger.positive, positive);
  assert.equal(item.caseLedger.negative, negative);
  assert.equal(item.caseLedger.withLocalReadBack, paired);
  assert.equal(item.caseLedger.restoredReadBacks, checks.length);
  assert.deepEqual(
    item.caseLedger.undeclaredRefusals,
    checks
      .filter((x) => x.installedContrast.declared === false)
      .map((x) => x.operation),
  );
  assert.equal(
    item.caseLedger.localRefusalPairs,
    checks.filter((x) => x.localPair).length,
  );
  const original = item.links.find(
    (x) => x.operation === "provision",
  ).directObservation;
  assert.deepEqual(original.statuses, [200, 200, 409]);
  assert(
    original.originalRepeated &&
      original.replayedAcrossRestart &&
      original.unchangedOriginal,
  );
  for (const k of ["bpim", "bpimd", "bpim-contract-driver"])
    assert.match(item.identities.bins[k], /^[a-f0-9]{64}$/);
  assert.equal(new Set(Object.values(item.identities.bins)).size, 3);
  return {
    mode,
    positive,
    negative,
    paired,
    tests: tests.filter((x) => x.result === "passed").length,
    missingReadBack: checks
      .filter((x) => !x.readBack)
      .map((x) => x.requirement),
    native: gate.native,
    missing: gate.missing,
    qualified: gate.proposal.qualified,
  };
}

// A scoped comparison cannot supply a native verdict. Validate the public
// shape independently, including the absence of extra private fields.
function auditComparison(report) {
  const expected = {
    format: 1,
    selection: "compare",
    scope: "casefile-v1-comparison",
    cleaned: true,
    qualified: false,
    disposition: "hold",
    coreCredit: 0,
    draftComparison: {
      externalCredit: 0,
      status: "not admitted",
      executedAfterAdmission: false,
    },
    privateInputs: "pinned",
    inventoryCheckpoints: 3,
    observations: {
      verified: true,
      work: true,
      restarted: 3,
      relocated: 3,
      controls: 12,
      external: { attempts: 5, admitted: false },
    },
    identity: report.identity,
  };
  assert.match(report.identity, /^[a-f0-9]{64}$/);
  assert.deepEqual(report, expected);
  return {
    selection: report.selection,
    inventoryCheckpoints: report.inventoryCheckpoints,
    privateInputs: report.privateInputs,
    externalAttempts: report.observations.external.attempts,
    externalAdmitted: false,
    qualified: false,
    disposition: "hold",
  };
}

// Exercise role binding on real dispatch records before any report-level
// copy checks. Keep the numbers for report corruptions separate.
export function exerciseActors(base) {
  const calls = recover(base.links, base.selection);
  const input = { calls, support: base.signals };
  const rows = ledger(input);
  for (const row of rows) {
    const first = row.positive.settlements[0];
    assert(first, row.operation);
    const member = calls[first.suite][first.installation - 1].find(
      (x) => x.name === row.operation,
    );
    const hit = member.observed.find(
      (x) =>
        x.status === 200 && x.slot === first.slot && x.effect === first.effect,
    );
    assert(hit, row.operation);
    const slot = hit.slot;
    try {
      hit.slot =
        row.actor === "owner or named human" || slot === "reviewer"
          ? "worker"
          : "reviewer";
      assert.throws(() => ledger(input), {
        code: "ERR_ASSERTION",
        message: row.operation,
      });
    } finally {
      hit.slot = slot;
    }
  }
  return rows.length;
}

export function challenge(base) {
  audit(base);
  assert.equal(exerciseActors(base), 65);
  let refused = 0;
  function reject(change) {
    const report = structuredClone(base);
    change(report);
    assert.throws(() => audit(report), { code: "ERR_ASSERTION" });
    refused++;
  }
  for (const [i, row] of base.links.entries()) {
    reject((x) => x.links.splice(i, 1));
    reject((x) => x.caseLedger.cases.splice(i, 1));
    if (row.http.length) reject((x) => x.links[i].http.splice(0));
    const probe = base.caseLedger.cases[i].installedContrast;
    if (probe.status === 409) {
      // A real, unrelated refusal on the same endpoint is not proof of this contrast.
      reject((x) => {
        const calls = x.links[i].http.find(
          (h) => h.suite === "transfer" && h.installation === 2,
        );
        const denial = calls.observed.find(
          (call) => call.code === probe.code && call.slot === "owner",
        );
        denial.code =
          probe.code === "stale-generation"
            ? "restore-integrity"
            : "stale-generation";
      });
      reject(
        (x) =>
          (x.caseLedger.cases[i].installedContrast.declared = !probe.declared),
      );
    }
  }
  for (let i = 0; i < base.tests.length; i++)
    reject((x) => x.tests.splice(i, 1));
  for (let i = 0; i < base.boundaries.refusals.length; i++)
    reject((x) => x.boundaries.refusals.splice(i, 1));
  for (const mutate of [
    (x) => (x.qualified = !x.qualified),
    (x) => (x.disposition = x.disposition === "hold" ? "qualified" : "hold"),
    (x) =>
      (x.nativeGate.status =
        x.nativeGate.status === "held" ? "qualified" : "held"),
    (x) => x.coreCredit++,
    (x) => x.draftComparison.externalCredit++,
    (x) => (x.external = "admitted"),
    (x) => (x.privateInputs = "unverified"),
    (x) => x.caseLedger.positive++,
    (x) => x.caseLedger.negative++,
    (x) => (x.caseLedger.cases[0].positive.settlements[0].effect = "receipt"),
    (x) => (x.caseLedger.cases[0].condition = "unbound"),
    (x) => (x.links[0].installed.rev = "changed"),
    (x) => (x.tests[0].result = "unobserved"),
    (x) => (x.links[0].credit = "granted"),
    (x) => (x.links[1].directObservation.replayedAcrossRestart = false),
    (x) => (x.links[1].directObservation.statuses[2] = 200),
    (x) => (x.caseLedger.cases[1].readBack = { suite: "unrelated" }),
    (x) => x.signals.decisionEffects.pop(),
    (x) =>
      x.signals.decisionEffects
        .find((row) => row.variants.includes("installed-custody"))
        .custodyChecks.pop(),
    (x) =>
      (x.signals.decisionEffects.find((row) =>
        row.variants.includes("installed-deadline"),
      ).custodyChecks[0].refusalSQLUnchanged = false),
    (x) =>
      (x.signals.decisionEffects.find((row) =>
        row.variants.includes("installed-custody"),
      ).custodyChecks[1].refusedActor = "worker"),
    (x) => x.signals.decisionEffects.at(-1).replayChecks.pop(),
    (x) => (x.signals.decisionEffects.at(-2).replayChecks[0].actor = "worker"),
    (x) =>
      (x.signals.decisionEffects.at(-1).replayChecks[0].sqlUnchanged = false),
    (x) => x.signals.decisionEffects[0].bindingChecks.pop(),
    (x) => x.signals.decisionEffects[1].guards.pop(),
    (x) => x.signals.decisionEffects[3].variants.pop(),
    (x) => x.signals.decisionEffects[2].operations.push("status"),
    (x) => x.signals.contrasts.pop(),
    (x) => x.caseLedger.restoredReadBacks--,
    (x) => x.caseLedger.undeclaredRefusals.push("reflect"),
    (x) =>
      (x.caseLedger.cases.find(
        (c) => c.installedContrast.status === 409,
      ).refusal.settlements[0].code = "unknown-contrast"),
    (x) => (x.caseLedger.cases[1].installedContrast.evidence = "lost"),
    (x) => (x.signals.contrasts[1].transaction = true),
    (x) => (x.signals.contrasts[3].status = 200),
    (x) => (x.caseLedger.cases[1].refusal.settlements[0].slot = "second"),
    (x) => x.boundaries.profiles.pop(),
    (x) => x.boundaries.operators.pop(),
    (x) => (x.boundaries.refusals[0].code = "undocumented"),
  ])
    reject(mutate);
  return refused;
}
if (
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  try {
    const report = JSON.parse(readFileSync(0, "utf8"));
    if (report.selection === "compare") {
      console.log(JSON.stringify(auditComparison(report)));
    } else {
      const card = {
        ...audit(report),
        inconsistentCopiesRefused: challenge(report),
      };
      if (report.audit) assert.deepEqual(report.audit, card);
      console.log(JSON.stringify(card));
    }
  } catch (error) {
    console.error(
      "Inconsistent projection",
      error.stack?.match(/(?:audit|ledger|calls)\.mjs:\d+/g)?.slice(0, 2),
    );
    process.exitCode = 1;
  }
}
