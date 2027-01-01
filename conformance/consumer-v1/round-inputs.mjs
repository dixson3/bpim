import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";

export const hash = (data) => createHash("sha256").update(data).digest("hex");
export const read = (path) => JSON.parse(readFileSync(path, "utf8"));
export function verify(driver, inputs) {
  assert.equal(
    spawnSync(driver, ["--verify-inputs", inputs], { stdio: "ignore" }).status,
    0,
    "inventory mismatch",
  );
}
export function localStory(driver, inputs) {
  verify(driver, inputs);
  const manifest = read(resolve(inputs, "manifest.json")).inputs;
  const keys = Object.keys(manifest).sort();
  const fixture = read(resolve(inputs, keys[11]));
  const oracle = read(resolve(inputs, keys[0]));
  const defs = fixture.definitions;
  const names = fixture.logical_names;
  const file = (n) => readFileSync(resolve(inputs, n), "utf8");
  const schema = oracle.cases["accepts-schema"].values;
  const reviewer = file(defs.review).match(/:role "([^"]+)"/)[1];
  const roles = {};
  for (const [id, index, role] of [
    ["role-input", 2, schema.role],
    ["agent-input", 1, reviewer],
  ]) {
    roles[id] = {
      file: keys[index],
      role,
      sha256: manifest[keys[index]].sha256,
    };
  }
  const [title, dependent_title] = Array.from(
    file(defs.revision_a).matchAll(/:title "([^"]+)"/g),
    (x) => x[1],
  );
  const edition = {
    file: defs.original,
    sha256: manifest[defs.original].sha256,
  };
  return {
    fixture,
    oracle,
    names,
    edition,
    role: schema.role,
    owner: { title, dependent_title, names, roles },
    mounts: { a: defs.revision_a, b: defs.revision_b, checks: defs.review },
    valid: {
      kind: "complete",
      outputs: fixture.worker.valid.outputs,
      result: {
        ...fixture.worker.valid,
        artifact_sha256: hash(
          readFileSync(resolve(inputs, fixture.artifact.path)),
        ),
      },
    },
  };
}

export function publicStory(inputs) {
  const edition = read(resolve(inputs, "../declarations.json")).original;
  const names = {
    owner: "ticket",
    dependent: "publish",
    review_process: "inspect",
    review_step: "audit",
    approval_process: "signoff",
    approval_step: "decide",
  };
  return {
    edition,
    names,
    owner: { title: "Independent checks", dependent_title: "Publication" },
    mounts: { a: "plan-a.edn", b: "plan-b.edn", checks: "review.edn" },
    fixture: {
      actors: { human: "reviewer" },
      human: { choice: "approve" },
      review: {
        verdict: "accepted",
        failure_reason: "The synthetic inspection rejected this edition.",
      },
    },
  };
}
