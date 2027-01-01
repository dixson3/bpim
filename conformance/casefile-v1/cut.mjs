// All package contents and operator evidence remain inside this disposable home.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import { resolve } from "node:path";
import { session } from "../consumer-v1/session.mjs";
const [driver, inputs, stage] = process.argv.slice(2);
const at = (name) => resolve(process.env.STORY_CUT_DIR, name);
const read = (name) => JSON.parse(fs.readFileSync(at(name)));
const save = (name, x) =>
  fs.writeFileSync(at(name), JSON.stringify(x), { flag: "wx", mode: 0o600 });
function compare() {
  const ticket = read("pinned");
  const request = {
    ticket,
    destination: {
      installation: read("installation").installation,
      origin: process.env.BPIM_BASE_URL,
      authority: ticket.authority,
    },
  };
  const cli = (op, ...args) => {
    const env = {
      PATH: process.env.PATH,
      BPIM_ARCHIVE_ROOT: process.env.BPIM_ARCHIVE_ROOT,
      BPIM_ARCHIVE_KEY_FILE: at("key"),
    };
    if (op === "verify-restore") {
      for (const k of [
        "BPIM_RESTORE_ROOT",
        "BPIM_VERIFY_SOURCE_URL",
        "BPIM_VERIFY_DESTINATION_URL",
      ])
        env[k] = process.env[k];
    } else {
      env.BPIM_IMPORT_DATABASE_URL = process.env.BPIM_IMPORT_DATABASE_URL;
      env.BPIM_ARCHIVE_ROOT = at("target-store");
    }
    return JSON.parse(
      execFileSync(
        resolve(driver, "../bpim"),
        [op, "--request", at("request"), ...args],
        { env, stdio: ["ignore", "pipe", "ignore"] },
      ),
    );
  };
  save("request", request);
  assert.match(ticket.entry.locator, /^[a-zA-Z0-9._-]+$/);
  assert(![".", ".."].includes(ticket.entry.locator));
  const args = ["--package", at("store/bundles/" + ticket.entry.locator)];
  // Inspect only public inspection files. The command receives neither login
  // nor store key. Bind the failure control to an actual changed digest.
  const directory = resolve(args[1], "inspection");
  function inspect(digest) {
    return execFileSync(
      resolve(driver, "../bpim"),
      ["inspect", directory, "--expected-digest", digest],
      {
        env: { PATH: process.env.PATH },
        stdio: ["ignore", "pipe", "ignore"],
      },
    );
  }
  const expected = ticket.entry.public_digest;
  assert.match(expected, /^[a-f0-9]{64}$/);
  const first = JSON.parse(inspect(expected));
  assert(Number.isSafeInteger(first.cut) && first.cut > 0);
  assert.equal(first.cut, ticket.entry.cut.seq);
  assert.equal(first.handle, ticket.entry.handle);
  const changed = (expected[0] === "0" ? "1" : "0") + expected.slice(1);
  assert.throws(
    () => inspect(changed),
    (e) => e.status === 1 && e.signal === null && e.stdout.length === 0,
  );
  assert.deepEqual(JSON.parse(inspect(expected)), first);
  console.log("PASS operator inspection, changed digest refusal and readback");
  const imported = cli("import-case", ...args);
  assert.equal(imported.case_id, ticket.case_id);
  assert.deepEqual(cli("import-case", ...args), imported);
  const report = cli("verify-restore");
  assert.equal(report.state, "restore-verified");
  assert.equal(report.private_digest, ticket.entry.private_digest);
  assert.deepEqual(cli("verify-restore"), report);
  save("approval", report);
  console.log("PASS transfer and independent verification");
}
async function story() {
  const client = session(driver, inputs, {}, 160000);
  try {
    await client.request("probe");
    if (stage === "origin") {
      const proof = await client.request("installed_cut");
      const paired = await client.request("installed_ownership");
      assert.deepEqual(paired, {
        role_refused: true,
        ownership: "released",
        changed_attempt: true,
        cancelled: true,
        revoked: true,
      });
      assert.deepEqual(proof, { history: 3, sealed: true, unchanged: true });
    } else {
      assert(["activate", "retire"].includes(stage));
      const out = await client.request(
        stage === "activate" ? "installed_activation" : "installed_retirement",
      );
      assert.deepEqual(out, { active: stage === "activate", replayed: true });
    }
    await client.stop();
    console.log("PASS checked", stage);
  } finally {
    client.kill();
  }
}
if (stage === "compare") compare();
else await story();
