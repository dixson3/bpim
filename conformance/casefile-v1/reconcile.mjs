// The report is a projection, never a source of evidence for another run.
import assert from "node:assert/strict";
import fs from "node:fs";
import { createHash, randomUUID } from "node:crypto";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { byMember, collect, validateCalls } from "./calls.mjs";
import { boundaries, contractRow } from "./boundary.mjs";
import {
  checkLedger,
  verdict,
  decisionEffects,
  definitions,
  ledger,
} from "./ledger.mjs";
import { checkGeneration } from "./generation.mjs";
import { audit, challenge } from "./audit.mjs";
const [root, mode, phase] = process.argv.slice(2),
  here = fileURLToPath(new URL(".", import.meta.url));
const at = (p) => resolve(root, p),
  read = (p) => fs.readFileSync(p, "utf8"),
  parse = (p) => JSON.parse(read(at(p)));
const hash = (value) => createHash("sha256").update(value).digest("hex");
const digest = (p) => hash(fs.readFileSync(p));
const pins = JSON.parse(read(resolve(here, "members.json")));
const table = (p) =>
  read(resolve(here, p))
    .trim()
    .split("\n")
    .slice(1)
    .map((x) => x.split("\t"));
const cases = table("witnesses.tsv");
const initiatives = table("inventory.tsv");
const suites = [
  "casefile",
  "resources",
  "restore",
  "guards",
  "ownership",
  "completion",
  "instances",
  "definitions",
  "decisions",
  "archive",
];
const source = () => {
  const tree = execFileSync(
    "git",
    [
      "ls-files",
      "-z",
      "--",
      "Cargo.toml",
      "Cargo.lock",
      "src",
      "examples",
      "tests",
      "scripts/postgres",
      "conformance/consumer-v1",
      "conformance/casefile-v1",
      "docs/specs/casefile-v1.md",
      "docs/native-casefile.md",
      "conformance/CASEFILE-REVIEW.md",
    ],
    { encoding: "utf8" },
  )
    .split("\0")
    .filter(Boolean)
    .sort();
  return hash(JSON.stringify(tree.map((x) => [x, digest(x)])));
};
const fixture = () =>
  hash(
    JSON.stringify(
      fs
        .readdirSync("conformance/consumer-v1/inputs")
        .sort()
        .map((x) => [x, digest("conformance/consumer-v1/inputs/" + x)]),
    ),
  );
const files = ["bpim", "bpimd", "bpim-contract-driver"];
const binaries = () =>
  Object.fromEntries(
    files.map((id) => {
      const binary = at("prefix/bin/" + id);
      assert.equal(fs.realpathSync(binary), binary);
      fs.accessSync(binary, fs.constants.X_OK);
      return [id, digest(binary)];
    }),
  );
const inputs = () => ({
  crate: digest(at("crate/Cargo.toml")),
  source: source(),
  fixtures: fixture(),
  lock: digest("Cargo.lock"),
  clientLock: digest("conformance/consumer-v1/Cargo.lock"),
  image: read(at("image.id")).trim(),
  bins: binaries(),
});
function inventory() {
  definitions();
  const spec = read("docs/specs/casefile-v1.md");
  const review = read("conformance/CASEFILE-REVIEW.md");
  const native = read("docs/native-casefile.md");
  const rust = read("src/casefile.rs")
    .split("const MEMBERS:")[1]
    .split("];")[0]
    .match(/"[a-z-]+"/g)
    .map(JSON.parse);
  const names = pins.operations.map((x) => x.name);
  assert.equal(new Set(names).size, 65);
  assert.deepEqual(rust, names);
  assert.deepEqual(
    [...spec.matchAll(/<a id="cf-([a-z-]+)"/g)].map((x) => x[1]).sort(),
    [...names].sort(),
  );
  assert.deepEqual(
    initiatives.map((x) => x[0]),
    names,
  );
  assert(native.includes("specs/casefile-v1.md#members"));
  for (const error of pins.refusals) assert(review.includes("`" + error + "`"));
  assert.equal(pins.refusals.length, 44);
  for (const [
    name,
    req,
    profile,
    actor,
    style,
    criteria,
    id,
    fields,
    guard,
    positive,
    denial,
    family,
  ] of initiatives) {
    const pin = pins.operations.find((x) => x.name === name);
    const row = spec.split("\n").find((x) => x.includes('id="' + req + '"'));
    assert.equal(req, "cf-" + name);
    assert.equal(id, "sys/packages/bpim.casefile/" + name);
    assert(row.includes(profile + ", " + actor + " | "));
    assert(
      row
        .split("|")[3]
        .trim()
        .startsWith({ read: "R", guarded: "W", create: "P" }[style] + " "),
    );
    assert.deepEqual(
      [...row.split("|")[3].matchAll(/`([a-z_0-9]+)`/g)].map((x) => x[1]),
      fields.split(" ").filter(Boolean),
    );
    assert(guard && positive && denial && criteria && family);
    for (const field of ["arguments", "response", "guard", "example", "rev"])
      assert.match(pin[field], /^[0-9a-f]{64}$/);
  }
  assert.equal(new Set(cases.map((x) => x[0])).size, cases.length);
  for (const row of cases)
    assert(row.length === 6 && row.every(Boolean) && suites.includes(row[2]));
}
// The runner forces one libtest thread. A fixture can write diagnostics
// after the test name but before libtest prints its terminal verdict.
function passedNames(log) {
  const names = [];
  let pending;
  for (const line of log.split("\n")) {
    const header = /^test (\S+) \.\.\. (.*)$/.exec(line);
    if (header) {
      assert.equal(pending, undefined);
      pending = header[1];
    }
    const outcome = header ? header[2] : line;
    if (outcome === "ok") {
      assert(pending);
      names.push(pending);
      pending = undefined;
    } else if (header && outcome.startsWith("ignored")) {
      pending = undefined;
    } else if (line.startsWith("test result:")) {
      assert.equal(pending, undefined);
    }
  }
  assert.equal(pending, undefined);
  return names;
}

function publicFacts() {
  const casesRun = {};
  for (const suite of suites) {
    const log = read(at("provider-" + suite));
    const footer = [
      ...log.matchAll(
        /^test result: ok\. (\d+) passed; 0 failed; (\d+) ignored; 0 measured; \d+ filtered out;/gm,
      ),
    ];
    assert(footer.length > 0 && !/^error:|\.\.\. FAILED$/m.test(log));
    const names = passedNames(log);
    assert(names.length > 0);
    assert.equal(
      names.length,
      footer.reduce((sum, m) => sum + Number(m[1]), 0),
    );
    assert.equal(new Set(names).size, names.length);
    casesRun[suite] = [...new Set(names)].sort();
  }
  const records = read(at("transfer"))
    .split("\n")
    .filter((line) => line.startsWith("WITNESS "));
  assert.equal(records.length, 1);
  const contrasts = JSON.parse(records[0].slice(8));
  checkGeneration(contrasts);
  const lines = (which) => read(at("consumer-" + which)).split("\n");
  const archives = lines("offline"),
    cycles = lines("cycles"),
    supplement = lines("recovery");
  const cuts = archives
    .filter((x) => x.startsWith("PASS disconnected "))
    .map((x) => x.split(" ").slice(2).join(" "));
  const failureCount = archives.filter((x) =>
    x.startsWith("REFUSED before open "),
  ).length;
  const branches = cycles.filter(
    (x) =>
      x.startsWith("PASS live/restarted ") ||
      x.startsWith("PASS authenticated relocation "),
  );
  const delivery = supplement
    .filter((x) => x.startsWith("PASS synthetic public case "))
    .map((x) => x.split(" ").at(-1));
  for (const log of [archives, cycles, supplement])
    assert(
      !log.some((x) =>
        /^(?:FAILED|Error:|AssertionError|.*run failed)/.test(x),
      ),
    );
  const counts = cycles.filter(
    (x) => x === "PASS aggregate diagnostic coverage published 12 of 12",
  ).length;
  const restart = cycles
    .filter((x) => x.startsWith("PASS work ") || x.startsWith("PASS retry "))
    .map((x) => x.split(" ").at(-1));
  assert.deepEqual(restart, [pins.catalog, pins.catalog]);
  assert(cycles.includes("PASS guarded request and human decision"));
  const recoveryControls = supplement.filter((x) => x.startsWith("REFUSED "));
  const result = {
    casesRun,
    decisionEffects: decisionEffects(
      read(at("provider-decisions")),
      casesRun.decisions,
    ),
    cuts,
    contrasts,
    failureCount,
    branches,
    counts,
    delivery,
    recoveryControls,
    recovery: supplement.includes(
      "PASS relocated recovery evidence and negative controls",
    ),
  };
  if (mode === "paired") result.exact = exactFacts();
  return result;
}
// These are the very same installed comparisons for paired and compare.
// Each arm must complete between observations of the physical inventories.
function exactFacts() {
  assert.equal(read(at("exact-inventories")), "verified\n".repeat(3));
  const paired = read(at("paired")),
    draft = read(at("draft"));
  assert.equal(
    paired
      .split("\n")
      .filter(
        (x) =>
          x.startsWith("PASS aggregate diagnostic coverage") &&
          x.endsWith("12 of 12"),
      ).length,
    2,
  );
  assert.equal(
    paired
      .split("\n")
      .filter((x) => x.startsWith("PASS authenticated relocation ")).length,
    6,
  );
  assert.equal(
    paired.split("\n").filter((x) => x.startsWith("PASS live/restarted "))
      .length,
    6,
  );
  // Compare both real driver runs. A repeated variant must not displace the
  // unselected baseline or hide a different second-arm admission decision.
  const failed = '1 [[0,"pass"],[1,"fail"]]';
  const admission = ["default", ...Array(4).fill("selected")].map(
    (tag) => `external ${tag} ${failed}`,
  );
  for (const arm of [draft, paired]) {
    const lines = arm.split("\n");
    assert.deepEqual(
      lines.filter((x) => x.startsWith("external ")).sort(),
      admission,
    );
    assert.equal(
      lines.filter(
        (x) => x.startsWith("work observations ") && x.endsWith(" passed"),
      ).length,
      2,
    );
  }
  return {
    verified: true,
    work: true,
    restarted: 3,
    relocated: 3,
    controls: 12,
    external: { attempts: admission.length, admitted: false },
  };
}

function evaluate(x, disposition) {
  assert.equal(x.mode, mode);
  const decision = verdict(x.checks, mode, x.support);
  assert.deepEqual(x.proposal, decision.proposal);
  assert.equal(x.proposal.coreCredit, 0);
  assert.equal(x.proposal.disposition, disposition);
  assert.deepEqual(x.limits, boundaries());
  assert.deepEqual(
    x.expectedAssertions,
    cases.map(([id, , suite, name]) => [id, suite, name]),
  );
  assert.deepEqual(x.baseline, x.finish);
  assert.equal(x.finish.source, source());
  assert.equal(x.finish.fixtures, fixture());
  assert.match(x.nonce, /^[a-f0-9-]{36}$/);
  if (phase !== "project")
    assert.equal(x.cleaned, !fs.existsSync(at("private")));
  assert(!JSON.stringify(x).includes("local-sentinel-" + x.nonce));
  validateCalls(x.calls, mode);
  checkGeneration(x.support.contrasts);
  checkLedger(x);
  assert.equal(x.callDigest, hash(JSON.stringify(x.calls)));
  const h = x.wire;
  assert.equal(h.identity, x.finish.bins["bpim-contract-driver"]);
  assert.equal(h.server, x.finish.bins.bpimd);
  assert.equal(h.revision, pins.catalog);
  assert.notEqual(h.first, h.second);
  assert.deepEqual(h.observed, pins.declarations);
  assert.deepEqual(h.provision, [200, 200, 409]);
  assert.equal(h.conflict, "request-conflict");
  assert.equal(h.opened, 200);
  assert.equal(h.listed, 2);
  assert.equal(h.durable, true);
  assert.equal(h.repeat, true);
  assert.equal(h.replay, true);
  assert.equal(h.readBack, true);
  assert(h.cursor > 0 && h.heads > 0 && h.generation === 1);
  const proof = x.support;
  for (const [id, , suite, name] of cases) {
    assert(proof.casesRun[suite]?.includes(name), id);
  }
  assert.equal(disposition, decision.proposal.disposition);

  assert.deepEqual(proof.cuts, ["work 21 6", "normal 30 7", "held 34 8"]);
  assert.equal(proof.failureCount, 21);
  assert.equal(proof.counts, 1);
  const branches = ["live/restarted", "authenticated relocation"].flatMap((k) =>
    ["approval", "review", "exhaustion"].map(
      (s) => "PASS " + k + " published " + s,
    ),
  );
  assert.deepEqual(proof.branches, branches);
  assert.deepEqual(
    proof.delivery,
    read("conformance/consumer-v1/recovery.mjs")
      .split("const cases = [")[1]
      .split("];")[0]
      .match(/"[a-z-]+"/g)
      .map(JSON.parse),
  );
  assert.equal(proof.delivery.length, 18);
  assert(proof.recovery);
  const refused = [
    "extra-effect",
    "changed-receipt",
    "duplicate-submit",
    "changed-successor",
  ].map((x) => "REFUSED " + x);
  assert.deepEqual(proof.recoveryControls, [...refused, ...refused]);
  if (mode === "paired")
    assert.deepEqual(proof.exact, {
      verified: true,
      work: true,
      restarted: 3,
      relocated: 3,
      controls: 12,
      external: { attempts: 5, admitted: false },
    });
  else assert.equal(proof.exact, undefined);
}
function controls(base) {
  let changes = [
    (x) => x.wire.observed.pop(),
    (x) => x.expectedAssertions.pop(),
    (x) => (x.support.casesRun.restore = []),
    (x) => (x.wire.observed[0].signature = "stale"),
    (x) => (x.wire.observed[1].example = "stale"),
    (x) => (x.wire.revision = "absent"),
    (x) => (x.wire.identity = "wrong"),
    (x) => (x.wire.first = x.wire.second),
    (x) => (x.finish.image = "offline"),
    (x) => (x.wire.opened = 503),
    (x) => (x.wire.conflict = "accepted"),
    (x) => x.wire.listed++,
    (x) => (x.wire.leak = "local-sentinel-" + x.nonce),
    (x) => (x.cleaned = !x.cleaned),
    (x) => delete x.support.cuts,
    (x) => x.support.branches.pop(),
    (x) => (x.support.counts = 0),
    (x) => x.support.delivery.pop(),
    (x) => (x.wire.listed = 3),
    (x) => x.wire.provision.pop(),
    (x) => (x.finish.fixtures = "changed"),
  ];
  changes.push(
    (x) => x.support.recoveryControls.splice(1, 1),
    (x) => (x.support.recoveryControls[3] = "ACCEPTED changed-successor"),
  );
  changes.push(
    (x) => (x.wire.repeat = false),
    (x) => (x.wire.replay = false),
    (x) => (x.wire.readBack = false),
  );
  changes.push(
    (x) => x.calls.registry[0].find((y) => y.name === "provision").accepted++,
    (x) => x.calls.registry[1].splice(0),
    (x) => (x.calls.registry[0][0].name = "not-registered"),
    (x) => (x.calls.registry[0][0].principal = "injected"),
    (x) => (x.callDigest = "stale"),
    (x) => (x.expectedAssertions[0][2] = "missing-assertion"),
    (x) => (x.limits.profiles[0].policy = "optional"),
    (x) => x.limits.operators.pop(),
    (x) => (x.limits.refusals[0].code = "stale-refusal"),
    (x) => x.limits.mappings.pop(),
    (x) => (x.limits.revisions.spec = "stale"),
    (x) => (x.proposal.qualified = !x.proposal.qualified),
    (x) => x.proposal.coreCredit++,
    (x) => (x.proposal.disposition = "release"),
  );
  const ledgerFaults = [
    (x) => x.support.decisionEffects.pop(),
    (x) =>
      x.support.decisionEffects
        .find((row) => row.variants.includes("installed-custody"))
        .custodyChecks.pop(),
    (x) =>
      (x.support.decisionEffects.find((row) =>
        row.variants.includes("installed-deadline"),
      ).custodyChecks[0].refusalSQLUnchanged = false),
    (x) =>
      (x.support.decisionEffects.find((row) =>
        row.variants.includes("installed-custody"),
      ).custodyChecks[1].refusedActor = "worker"),
    (x) => x.support.decisionEffects.at(-1).replayChecks.pop(),
    (x) => (x.support.decisionEffects.at(-2).replayChecks[0].actor = "worker"),
    (x) =>
      (x.support.decisionEffects.at(-1).replayChecks[0].sqlUnchanged = false),
    (x) => x.support.decisionEffects[0].bindingChecks.pop(),
    (x) => x.support.decisionEffects[1].guards.pop(),
    (x) => x.support.decisionEffects[0].variants.pop(),
    (x) => (x.support.decisionEffects[1].operations[0] = "status"),
    (x) => x.checks.pop(),
    (x) => x.checks[0].positive.settlements.splice(0),
    (x) => (x.checks[0].positive.settlements[0].slot = "worker"),
    (x) => (x.checks[0].positive.settlements[0].effect = "receipt"),
    (x) => x.checks[1].refusal.settlements.splice(0),
    (x) => (x.checks[1].expected = "unrelated"),
    (x) => (x.checks[1].protectedReadBack = "unchecked"),
    (x) => (x.checks[1].provider.test = "unregistered"),
    (x) => (x.checks[1].witness = "missing"),
    (x) => (x.checks[1].schema.input = "stale"),
    (x) => (x.checks[1].qualification = "qualified"),
    (x) => (x.checks[1].object = "wrong case"),
    (x) => (x.checks[1].readBack = null),
    (x) => (x.checks[1].condition = "omitted"),
    (x) => (x.checks[1].guard = "removed"),
    (x) => (x.checks[1].positive.settlements[0].status = 202),
  ];
  changes.push(...ledgerFaults);
  for (const [index] of base.support.contrasts.entries()) {
    changes.push((x) => x.support.contrasts.splice(index, 1));
  }
  changes.push(
    (x) => (x.support.contrasts[0].status = 200),
    (x) => (x.support.contrasts[2].code = "wrong-generation"),
    (x) =>
      (x.checks.find(
        (row) => row.installedContrast.status === 409,
      ).installedContrast.declared = false),
    (x) =>
      (x.checks.find(
        (row) => row.installedContrast.status === 409,
      ).refusal.settlements[0].code = "changed-guard"),
    (x) => (x.support.contrasts[0].transaction = true),
    (x) => (x.support.contrasts[1].history = "changed"),
    (x) => (x.support.contrasts[1].guardState = "changed"),
    (x) => (x.support.contrasts[1].evidence = "changed"),
    (x) => (x.checks[0].installedContrast.status = 204),
  );
  for (const change of changes) {
    evaluate(base, base.proposal.disposition);
    const copy = structuredClone(base);
    change(copy);
    assert.throws(() => evaluate(copy, base.proposal.disposition), {
      code: "ERR_ASSERTION",
    });
  }
  assert.throws(
    () => evaluate(base, base.proposal.qualified ? "hold" : "qualified"),
    { code: "ERR_ASSERTION" },
  );
  return changes.length + 1;
}
function main() {
  inventory();
  if (phase === "start") {
    fs.writeFileSync(
      at("began"),
      JSON.stringify({ nonce: randomUUID(), baseline: inputs() }),
      { flag: "wx" },
    );
    return;
  }
  if (phase === "project") {
    const first = parse("began");
    if (mode === "compare") {
      const exact = exactFacts();
      const finish = inputs();
      assert.deepEqual(first.baseline, finish);
      fs.writeFileSync(
        at("window.json"),
        JSON.stringify({ mode, ...first, finish, exact }),
        { flag: "wx", mode: 0o600 },
      );
      process.exit(0);
    }
    const series = publicFacts();
    const wire = parse("observations");
    const calls = collect(root, mode);
    assert.deepEqual(first.baseline, inputs());
    const sample = {
      ...first,
      mode,
      limits: boundaries(),
      finish: inputs(),
      wire,
      support: series,
      calls,
      callDigest: hash(JSON.stringify(calls)),
      expectedAssertions: cases.map(([id, , suite, name]) => [id, suite, name]),
      cleaned: null,
    };
    sample.checks = ledger(sample);
    sample.proposal = verdict(sample.checks, mode, series).proposal;
    evaluate(sample, sample.proposal.disposition);
    fs.writeFileSync(at("window.json"), JSON.stringify(sample), {
      flag: "wx",
      mode: 0o600,
    });
    return;
  }
  assert.ok(!fs.existsSync(at("private")));
  const sample = parse("window.json");
  sample.cleaned = !fs.existsSync(at("private"));
  if (mode === "compare") {
    // This lane only compares two opt-in consumers. Never union it with a
    // portable report from a different store, source snapshot, or nonce.
    assert.equal(sample.mode, mode);
    assert.equal(sample.cleaned, true);
    assert.match(sample.nonce, /^[0-9a-f-]{36}$/);
    assert.deepEqual(sample.baseline, sample.finish);
    assert.equal(sample.finish.source, source());
    assert.equal(sample.finish.fixtures, fixture());
    assert.deepEqual(sample.exact, {
      verified: true,
      work: true,
      restarted: 3,
      relocated: 3,
      controls: 12,
      external: { attempts: 5, admitted: false },
    });
    const report = {
      format: 1,
      selection: mode,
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
      observations: sample.exact,
      identity: hash(JSON.stringify(sample.finish)),
    };
    fs.writeFileSync(at("report.json"), JSON.stringify(report), {
      flag: "wx",
      mode: 0o600,
    });
    process.exit(0);
  }
  const gate = verdict(sample.checks, mode, sample.support);
  const faults = controls(sample);
  assert.equal(sample.cleaned, true);
  const coverage = initiatives.filter(([name]) =>
    byMember(sample.calls, name).some((hit) => hit.http200 > 0),
  ).length;
  const registry = sample.wire;
  const contrasts = {
    reflect: {
      actor: "public",
      observed: registry.observed.length,
      revision: registry.revision,
    },
    provision: {
      actor: "synthetic owner",
      sameKey: "same then changed title",
      statuses: registry.provision,
      refusal: registry.conflict,
      originalRepeated: registry.repeat,
      replayedAcrossRestart: registry.replay,
      memberCountAfterRestart: registry.listed,
      unchangedOriginal: registry.readBack,
    },
    open: {
      actor: "synthetic owner",
      status: registry.opened,
      unchangedOriginal: registry.readBack,
    },
    list: { actor: "synthetic owner", visibleAfterRestart: registry.listed },
  };
  const rows = initiatives.map(
    ([
      operation,
      requirement,
      profile,
      actor,
      mode,
      criteria,
      route,
      fields,
      guard,
      want,
      denial,
      family,
    ]) => ({
      operation,
      requirement,
      profile,
      actor,
      mode,
      criteria,
      route,
      fields,
      guard,
      want,
      denial,
      family,
      contract: contractRow(requirement),
      installed: sample.wire.observed.find((x) => x.name === operation),
      http: byMember(sample.calls, operation),
      dispatch: byMember(sample.calls, operation).some((hit) => hit.http200 > 0)
        ? "settled"
        : "unattributed",
      directObservation: contrasts[operation] ?? null,
      denialPaired: !!sample.checks.find((x) => x.operation === operation)
        .localPair,
      credit: sample.checks.find((x) => x.operation === operation)
        .qualification,
    }),
  );
  const report = {
    format: 1,
    selection: mode,
    scope: "bpim.casefile/1.0.0",
    observed: "installed exercise passed",
    ...sample.proposal,
    origin: "local synthetic",
    links: rows,
    caseLedger: {
      version: 1,
      cases: sample.checks,
      requirementOrder: sample.checks.map((x) => x.requirement),
      positive: sample.checks.filter((x) => x.positive.settlements.length)
        .length,
      negative: sample.checks.filter((x) => x.refusal.settlements.length)
        .length,
      withLocalReadBack: sample.checks.filter((x) => x.readBack).length,
      localRefusalPairs: sample.checks.filter((x) => x.localPair).length,
      restoredReadBacks: sample.checks.filter((x) => x.installedContrast)
        .length,
      undeclaredRefusals: sample.checks
        .filter((x) => x.installedContrast.declared === false)
        .map((x) => x.operation),
      perMemberDecision: gate.native ? "observed" : "incomplete",
      missing: gate.missing,
    },
    installedContrasts: [
      {
        suite: "transfer",
        installation: 1,
        role: "owner",
        target: "retained-note",
        calls: ["put-revision", "history", "show", "tombstone"],
        observations: [
          "single revision after changed-key conflict",
          "stale head refused at two revisions",
          "three revisions after identical removal replay",
        ],
      },
      {
        suite: "transfer",
        installation: 1,
        role: "owner",
        target: "synthetic package",
        calls: ["register-blob", "close", "seal", "status", "export", "verify"],
        observations: [
          "changed bytes refused",
          "pre-publication verification refused and cut unchanged",
          "same transaction, call and value on close, seal, export and verification replay",
          "published digest equals verified and re-read digest",
        ],
      },
      {
        suite: "transfer",
        installation: 1,
        role: "owner and two named workers",
        target: "one occurrence, two authorized runs",
        calls: [
          "grant-worker",
          "authorize-run",
          "claim",
          "heartbeat",
          "handoff",
          "redeem",
          "release",
          "cancel-handoff",
          "expire",
          "revoke-run",
        ],
        observations: [
          "owner claim refused",
          "recipient settlement excluded original holder",
          "replayed receipt after handoff",
          "different attempt after transfer",
          "early expiry refused then clock-eligible attempt ended once",
          "cancellation and revocation replayed",
        ],
      },
      {
        suite: "transfer",
        installation: 2,
        role: "destination owner",
        target: "verified restore",
        calls: ["restore-status", "activate", "open", "history"],
        observations: [
          "replay before activation",
          "generation advanced once on replay",
          "three original revisions readable after activation",
        ],
      },
      {
        suite: "transfer",
        installation: 3,
        role: "source owner",
        target: "verified sealed source",
        calls: ["retire", "restore-status"],
        observations: [
          "identical retirement receipt",
          "retired state on new read",
        ],
      },
    ],
    nativeGate: {
      selection: mode,
      scope: "issue 7 native",
      status: gate.native ? "qualified" : "held",
      missing: gate.missing,
      profiles: gate.groups,
      comparisonObserved: gate.compared,
      externalCertificationRequired: false,
      requiresPairedObservations: true,
    },
    boundaries: sample.limits,
    controls: faults,
    settledMembers: coverage,
    memberDigest: sample.callDigest,
    identities: sample.finish,
    tests: cases.map(
      ([id, criteria, suite, assertion, expected, contrast]) => ({
        id,
        criteria,
        suite,
        assertion,
        expected,
        contrast,
        result: sample.support.casesRun[suite]?.includes(assertion)
          ? "passed"
          : "unobserved",
      }),
    ),
    signals: sample.support,
    privateInputs: mode === "paired" ? "pinned" : "unavailable",
    external: mode === "paired" ? "not admitted" : "unobserved",
    draftComparison: {
      admissionOrder: [
        "both inventory checks",
        "original harness integrity case",
        "original harness admission case",
      ],
      selection:
        mode === "paired"
          ? "baseline plus four separate contrasts"
          : "unavailable in this run",
      observations:
        mode === "paired"
          ? {
              invocations: sample.support.exact.external.attempts,
              integrityPassed: sample.support.exact.external.attempts,
              admissionFailed: sample.support.exact.external.attempts,
              originalExit: 1,
              downstream: "not reached",
            }
          : null,
      compatibleNative:
        mode === "paired"
          ? "direct assertions recorded separately"
          : "exact inputs not exercised",
      optionalFeatures: "no inferred support",
      upstreamCertification: "unclaimed",
      externalCredit: 0,
    },
    requirements: gate.native
      ? "native observations complete"
      : "incomplete per-member runtime observations",
  };
  // Challenge the serialized operator projection, not just the in-run state.
  const projection = JSON.parse(JSON.stringify(report));
  report.audit = {
    ...audit(projection),
    inconsistentCopiesRefused: challenge(projection),
  };
  const emitted = JSON.stringify(report);
  assert(!emitted.includes("local-sentinel-" + sample.nonce));
  fs.writeFileSync(at("report.json"), emitted, { flag: "wx", mode: 0o600 });
}
try {
  main();
} catch (e) {
  console.error(
    "refused",
    e.code ?? "invalid",
    e.stack?.match(/reconcile\.mjs:\d+/g)?.slice(0, 3),
  );
  process.exitCode = 1;
}
