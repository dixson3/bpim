import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, renameSync } from "node:fs";
import { resolve } from "node:path";
import { session } from "./session.mjs";

const hash = (bytes) => createHash("sha256").update(bytes).digest("hex");

// Public workflow reads are retained by the checker only. The reader receives
// the relocated file and the separately pinned anchor, never this comparison.
export async function capture({
  driver,
  inputs,
  root,
  locator,
  story,
  call,
  links,
}) {
  const destination = resolve(root, "cuts");
  const trust = resolve(root, "trust");
  for (const path of [destination, trust])
    mkdirSync(path, { recursive: true, mode: 0o700 });
  const path = resolve(root, story + ".signed");
  const anchor = resolve(trust, story + ".json");
  const receipt = await call("export", { path, anchor });
  assert.equal(hash(readFileSync(path)), receipt.sha256);
  assert.equal(hash(readFileSync(anchor)), receipt.anchor_sha256);
  const moved = resolve(destination, story + ".cut");
  renameSync(path, moved);
  const fresh = session(driver, inputs, {}, 180000);
  try {
    const api = fresh.request;
    const probe = await api("probe");
    const opened = await api("open", { mode: "live", locator });
    const now = await api("inspect");
    const proof = await api("evidence");
    const d = proof.document;
    assert.equal(now.cursor, receipt.cut);
    assert.deepEqual(now.heads, d.heads);
    assert.equal(d.cursor, receipt.cut);
    assert.equal(d.store, d.case.address);
    assert.equal(d.case.generation, opened.generation);
    assert.deepEqual(d.case.id, opened.store);
    assert.deepEqual(d.discovery.definitions.casefile, opened.profile);
    assert.equal(d.discovery.version, probe.backend_version);
    assert.deepEqual(d.discovery.catalog.body, probe.manifest);
    assert.equal(d.discovery.binding, probe.source_revision);
    if (story === "work")
      assert.deepEqual(await api("outcome", { run: links.run }), links);
    else {
      const recovered = await api("recovered");
      assert.deepEqual(recovered.bindings, links.bindings);
      assert.equal(recovered.cursor, d.cursor);
    }
    await fresh.stop();
    writeFileSync(
      resolve(root, story + ".expected"),
      JSON.stringify({ receipt, proof, links, now }),
      { mode: 0o600, flag: "wx" },
    );
    console.log(
      "Captured",
      story,
      receipt.cut,
      Object.keys(proof.inventory).length,
    );
  } finally {
    fresh.kill();
  }
}

export async function parents(options) {
  const { driver, inputs, root } = options;
  for (const story of ["normal", "held"]) {
    const peer = session(driver, inputs, {}, 180000);
    try {
      const call = peer.request;
      const locator = resolve(root, story + ".locator");
      await call("probe");
      await call("open", { mode: "create", locator });
      const links = await call("delivery_story", { route: story });
      await capture({ ...options, story, locator, call, links });
      await peer.stop();
    } finally {
      peer.kill();
    }
  }
}
