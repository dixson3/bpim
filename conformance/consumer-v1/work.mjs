import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");
export const digest = (packet) =>
  hash(
    JSON.stringify(packet, (_, value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? Object.fromEntries(
            Object.keys(value)
              .sort()
              .map((key) => [key, value[key]]),
          )
        : value,
    ),
  );
export async function mountStory(call, inputs, edition, profile) {
  const registry = {};
  const sources = {};
  for (const [alias, file] of Object.entries({
    leaf: "momotron-original",
    a: "plan-a",
    b: "plan-b",
    checks: "review",
  })) {
    const path = resolve(
      inputs,
      alias === "leaf" ? edition.file : file + ".edn",
    );
    const sha256 = hash(readFileSync(path));
    if (alias === "leaf") assert.equal(sha256, edition.sha256);
    sources[alias] = readFileSync(path, "utf8");
    const mounted = await call("mount", { alias, path, sha256, profile });
    assert.equal(mounted.alias, alias);
    assert.equal(mounted.source_sha256, sha256);
    registry[alias] = mounted.definition;
  }
  const mounts = (await call("mounts")).mounts;
  assert.deepEqual(
    mounts.map((m) => m.alias).sort(),
    Object.keys(registry).sort(),
  );
  for (const m of mounts) {
    assert.equal(m.definition, registry[m.alias]);
    assert.equal(m.source, sources[m.alias]);
    assert.equal(m.source_id, `cases/${m.alias}.edn`);
    assert.equal(m.source_sha256, hash(sources[m.alias]));
  }
  assert.equal(new Set(mounts.map((m) => m.digest)).size, 4);
  const schema = await call("describe", {
    definition: registry.leaf,
    process: "task",
    element: "do",
  });
  const leaf = mounts.find((m) => m.alias === "leaf");
  assert.equal(schema.digest, leaf.digest);
  assert.equal(schema.source_id, leaf.source_id);
  assert.equal(schema.definition, leaf.definition);
  return { schema, registry, mounts };
}
export async function launch(call, owner, registry) {
  const invocation = {
    owner: owner.owner,
    plan: owner.plan,
    definition: registry.leaf,
    process: "task",
    hook: "work",
    generation: 1,
    params: {},
  };
  await call("invoke", { ...invocation, plan: registry.b }, true);
  const { run } = await call("invoke", invocation);
  const caller = await call("caller", { run });
  for (const [key, value] of Object.entries(invocation))
    assert.deepEqual(caller[key], value, key);
  async function acquire() {
    const jobs = (await call("ready", { run })).occurrences;
    assert.equal(jobs.length, 1);
    const occurrence = jobs[0].occurrence;
    const actor = "worker";
    const { attempt, dispatch } = await call("claim", {
      run,
      occurrence,
      actor,
    });
    assert.equal(dispatch.run, run);
    return { run, occurrence, actor, attempt };
  }
  return { run, caller, acquire };
}
