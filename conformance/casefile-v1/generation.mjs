// Functional migration exercise, solely on the public synthetic owner's just
// imported case. Use the installed examples as ordinary BDP contract inputs.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, randomUUID } from "node:crypto";

const local = (x) => JSON.parse(readFileSync(new URL(x, import.meta.url)));
const pins = local("./members.json");

const digest = (v) =>
  createHash("sha256").update(JSON.stringify(v)).digest("hex");

async function observe(operation, args) {
  const root = process.env.BPIM_BASE_URL;
  assert(/^http:\/\/127\.0\.0\.1:\d+$/.test(root));
  assert(pins.operations.some((x) => x.name === operation));
  const response = await fetch(
    root + "/casefile/sys/packages/bpim.casefile/" + operation + "/-/call",
    {
      method: "POST",
      redirect: "error",
      headers: {
        "Content-Type": "application/json",
        Accept: "application/json",
        Authorization: "Bearer " + process.env.BPIM_TOKEN,
      },
      signal: AbortSignal.timeout(18000),
      body: JSON.stringify({ arguments: args, idempotencyKey: randomUUID() }),
    },
  );
  if (response.status === 400) {
    assert(!response.headers.has("bdp-transaction-id"));
    await response.arrayBuffer();
    return { http: 400, body: null, receipt: false };
  }
  const data = await response.json();
  if (response.status === 409) assert(data.transaction == null);
  if (response.status === 409)
    assert(!response.headers.has("bdp-transaction-id"));
  return {
    http: response.status,
    body: data.outcome,
    receipt: data.transaction != null,
  };
}
async function read(name, input) {
  const answer = await observe(name, input);
  assert(answer.http === 200 && answer.body?.kind === "success");
  return answer.body.value;
}
export async function generation(work) {
  const original = JSON.parse(readFileSync(work("synthetic-case")));
  const current = await read("open", { id: original.id });
  assert.equal(current.generation, original.generation + 1);
  const old = { ...current, generation: original.generation };
  const url =
    process.env.BPIM_BASE_URL + "/casefile/sys/packages/bpim.casefile/catalog";
  const desc = await fetch(url, {
    redirect: "error",
    headers: { Accept: "application/json" },
    signal: AbortSignal.timeout(15000),
  });
  assert.equal(desc.status, 200);
  const pkg = (await desc.json()).body;
  assert.equal(digest(pkg), pins.catalog);
  const catalog = pkg.members;
  assert.equal(catalog.length, pins.operations.length);
  const snapshot = async () => {
    const state = await read("guard-state", { case: current });
    const evidence = await read("case-evidence", { case: current });
    const history = await read("history", {
      case: current,
      id: "retained-note",
    });
    assert.equal(history.length, 3);
    return [digest(state), digest(evidence), digest(history)];
  };
  const initial = await snapshot();
  const inspected = [];
  for (const [i, item] of catalog.entries()) {
    const name = item.name;
    assert.equal(name, pins.operations[i].name);
    assert.equal(digest(item.example), pins.operations[i].example);
    const example = item.example.request.arguments;
    const targeted = Object.hasOwn(example, "case");
    const input = targeted
      ? { ...example, case: old }
      : { ...example, unexpectedField: true };
    const answer = await observe(name, input);
    const reason = targeted ? answer.body?.error?.code : null;
    if (targeted) {
      assert.equal(answer.http, 409, name);
      assert.equal(answer.body?.kind, "failure");
      assert.equal(answer.body.error.kind, "bpim.casefile");
      assert(reason === expected(name), name);
    } else assert.equal(answer.http, 400, name);
    assert(!answer.receipt, name);
    assert.deepEqual(await snapshot(), initial, name);
    inspected.push({
      name,
      status: answer.http,
      code: reason,
      transaction: false,
      guardState: "equal",
      evidence: "equal",
      history: "equal",
    });
  }
  checkGeneration(inspected);
  return inspected;
}

export function expected(name) {
  if (name === "activate") return "restore-integrity";
  return [
    "tombstone",
    "register-blob",
    "close",
    "seal",
    "export",
    "status",
    "verify",
    "retire",
  ].includes(name)
    ? "archive-integrity"
    : "stale-generation";
}

function shape(operation) {
  return ["reflect", "provision", "list", "open", "candidates"].includes(
    operation,
  );
}
// Retain an exact, operation-specific mismatch as a blocker. It is not a
// declaration and must never extend the advertised set of refusal codes.
export function verifiedCode(name, code) {
  return (
    pins.refusals.includes(code) || (!shape(name) && code === expected(name))
  );
}

export function checkGeneration(rows) {
  assert(Array.isArray(rows));
  const expectedRows = pins.operations.map(({ name }) => ({
    name,
    status: shape(name) ? 400 : 409,
    code: shape(name) ? null : expected(name),
    transaction: false,
    guardState: "equal",
    evidence: "equal",
    history: "equal",
  }));
  assert.deepEqual(rows, expectedRows);
}
