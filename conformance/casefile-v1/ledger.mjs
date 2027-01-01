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
    const required = registry[name] ?? transfer[name];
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
    const direct = [
      "provision",
      "put-revision",
      "tombstone",
      "register-blob",
      "expire",
    ].includes(name);
    if (direct)
      assert(
        refusals.some(
          (x) =>
            x.slot === "owner" && x.suite === suite && x.installation === 1,
        ),
        name,
      );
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
      readBack: direct
        ? { suite, installation: 1, result: row.protectedReadBack }
        : null,
      qualification: direct ? "narrow paired contrast" : "review required",
    };
  });
}

export function checkLedger(run) {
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
