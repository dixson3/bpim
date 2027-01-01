// Explicit local-only checker. The public rehearsal has no input dependency on this command.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { resolve, join } from "node:path";
import { spawnSync } from "node:child_process";
import { preflight } from "./native-admission.mjs";
import { exercise } from "./local-work.mjs";
import { digest } from "./work.mjs";
import { observeDeclaration } from "./controls.mjs";

const [driver, inputs, scratch] = process.argv.slice(2);
if (!driver || !inputs || !scratch || resolve(inputs) !== inputs)
  throw Error("absolute input required");
process.umask(0o077);
const hash = (b) => createHash("sha256").update(b).digest("hex");
function verify() {
  const r = spawnSync(driver, ["--verify-inputs", inputs], { stdio: "ignore" });
  assert.equal(r.status, 0, "input inventory");
}
function pinned(fn) {
  verify();
  try {
    return fn();
  } finally {
    verify();
  }
}
async function guarded(fn) {
  verify();
  try {
    return await fn();
  } finally {
    verify();
  }
}
function official(variant) {
  const temp = mkdtempSync(join(scratch, "external-"));
  try {
    const file = join(temp, "observed.json");
    const selection = variant ? ["--semantic-definition", variant] : [];
    const result = pinned(() =>
      spawnSync(
        "uv",
        [
          "run",
          "--no-project",
          "python",
          "-B",
          join(inputs, "run.py"),
          "--report",
          file,
          ...selection,
          "--driver",
          driver,
        ],
        {
          cwd: temp,
          timeout: 90000,
          stdio: "ignore",
          env: {
            ...process.env,
            HOME: temp,
            TMPDIR: temp,
            UV_CACHE_DIR: join(temp, "cache"),
            UV_PYTHON_INSTALL_DIR:
              process.env.UV_PYTHON_INSTALL_DIR ||
              join(process.env.HOME, ".local/share/uv/python"),
            UV_OFFLINE: "1",
            UV_PYTHON_PREFERENCE: "only-managed",
            PYTHONDONTWRITEBYTECODE: "1",
            STORY_INPUTS: inputs,
          },
        },
      ),
    );
    assert.ok(!result.error && result.signal === null, "harness invocation");
    assert.ok(existsSync(file), "missing harness report");
    const data = JSON.parse(readFileSync(file));
    assert.ok(Array.isArray(data.cases));
    const reached = data.cases.map((row) => [
      row.id ?? row.name ?? row.case,
      row.status,
    ]);
    assert.equal(data.totals.total, reached.length);
    const safe = reached.map(([key, status]) => [
      ["pin-integrity", "admission"].indexOf(key),
      status,
    ]);
    console.log(
      "external",
      variant ? "selected" : "default",
      result.status,
      JSON.stringify(safe),
    );
    assert.equal(result.status, 1);
    assert.deepEqual(safe, [
      [0, "pass"],
      [1, "fail"],
    ]);
    return { exit: result.status, totals: data.totals, reached };
  } finally {
    rmSync(temp, { recursive: true, force: true });
  }
}
async function main() {
  verify();
  const manifest = JSON.parse(readFileSync(join(inputs, "manifest.json")));
  const files = Object.keys(manifest.inputs).sort();
  const read = (name) => readFileSync(join(inputs, name));
  const expected = JSON.parse(read(files[0]));
  const story = JSON.parse(read(files[11]));
  const profile = JSON.parse(read(files[12]));
  official();
  for (const choice of Object.keys(expected.semantic_negative_probes))
    official(choice);
  await guarded(() =>
    preflight({ driver, inputs, scratch }, story, expected, profile),
  );
  const names = story.logical_names;
  const def = story.definitions;
  const role = expected.cases["accepts-schema"].values.role;
  const audit = read(def.review)
    .toString()
    .match(/:role "([^"]+)"/)[1];
  const roles = {};
  for (const [id, index, logical] of [
    ["role-input", 2, role],
    ["agent-input", 1, audit],
  ])
    roles[id] = {
      file: files[index],
      role: logical,
      sha256: hash(read(files[index])),
    };
  for (const logical of Object.values(story.actors)) {
    assert.equal(typeof logical, "string");
    assert.ok(logical.length);
  }
  assert.equal(new Set(Object.values(story.actors)).size, 4);
  assert.equal(story.artifact.path, files[3]);
  const plan = read(def.revision_a).toString();
  const [title, dependent_title] = Array.from(
    plan.matchAll(/:title "([^"]+)"/g),
    (x) => x[1],
  );
  const valid = {
    kind: "complete",
    outputs: story.worker.valid.outputs,
    result: {
      ...story.worker.valid,
      artifact_sha256: hash(read(story.artifact.path)),
    },
  };
  const mapping = {
    names,
    role,
    owner: { title, dependent_title, names, roles },
    mounts: { a: def.revision_a, b: def.revision_b, checks: def.review },
    valid,
  };
  assert.equal(valid.result.artifact_sha256, story.artifact.sha256);
  const primary = { file: def.original, sha256: hash(read(def.original)) };
  assert.equal(digest(valid).length, 64);
  assert.ok(profile.capabilities);
  let blocked = 0;
  for (const variant of Object.keys(expected.semantic_negative_probes)) {
    const edition = {
      file: def[variant],
      sha256: manifest.inputs[def[variant]].sha256,
    };
    for (const probe of ["accepts-schema", "summary-projection"]) {
      try {
        const result = await guarded(() =>
          observeDeclaration(
            { driver, inputs, scratch, story: mapping },
            edition,
            probe,
          ),
        );
        assert.equal(
          result.diagnostic === null ? "pass" : "fail",
          expected.semantic_negative_probes[variant][probe],
        );
      } catch (error) {
        if (
          error.message !== "mount checks" ||
          !/^mount (provider_error|missing_field)/.test(error.cause?.message)
        )
          throw error;
        blocked++;
        console.log("exact shared mount refused before claim", probe);
      }
    }
  }
  if (!blocked) {
    for (const name of ["success", "retry", "failure"])
      await guarded(() =>
        exercise(
          {
            driver,
            inputs,
            scratch,
            story: mapping,
            edition: primary,
            scenario: story,
            expected,
          },
          name,
        ),
      );
    return;
  }
  assert.equal(blocked, 8);
  console.log(
    "Exact four-mount story FAILED. Remaining runs are separate public-hook comparisons, excluded from exact verdicts.",
  );
  process.exitCode = 1;
  process.env.STORY_PUBLIC_INPUTS = resolve("conformance/consumer-v1/inputs");
  const subset = {
    ...mapping,
    comparison: true,
    owner: {
      ...mapping.owner,
      public_control: true,
      names: {
        ...names,
        review_process: "inspect",
        approval_process: "signoff",
      },
    },
    mounts: { ...mapping.mounts, checks: "review.edn" },
  };
  for (const n of ["success", "retry", "failure"])
    await guarded(() =>
      exercise(
        {
          driver,
          inputs,
          scratch,
          story: subset,
          edition: primary,
          scenario: story,
          expected,
        },
        n,
      ),
    );
  for (const [key, probe] of Object.entries(
    expected.semantic_negative_probes,
  )) {
    const entry = { file: def[key], sha256: manifest.inputs[def[key]].sha256 };
    for (const criterion of ["accepts-schema", "summary-projection"]) {
      const row = await guarded(() =>
        observeDeclaration(
          {
            driver,
            inputs,
            scratch: mkdtempSync(join(scratch, "aux-")),
            story: subset,
          },
          entry,
          criterion,
        ),
      );
      assert.equal(row.source_sha256, entry.sha256);
      const observed = row.diagnostic === null ? "pass" : "fail";
      assert.equal(observed, probe[criterion]);
      console.log("independent control", criterion, observed);
    }
  }
}
try {
  await main();
} catch (e) {
  console.error(
    "FAILED local inspection",
    e.code ?? "check",
    [
      "verified",
      "summary",
      "plan_a_sha256",
      "plan_b_sha256",
      "artifact_sha256",
      "outcome",
      "producer_element",
      "end",
      "worker_role_sha256",
      "process_definition_sha256",
      "missing relation endpoint",
    ].find((k) => e.message.startsWith(k)),
    e.stack?.match(/\b(?:local|controls|session|work)\.mjs:\d+/g)?.slice(0, 3),
  );
  process.exitCode = 1;
}
