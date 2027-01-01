// Run only inside the disposable installation. Retain public facts in memory.
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { createHash } from "node:crypto";
import { session } from "../consumer-v1/session.mjs";

const [driver, inputs, scratch, phase] = process.argv.slice(2);
const base = process.env.BPIM_BASE_URL;
const service = base + "/casefile/";
const at = (n) => resolve(scratch, n);
const digest = (b) => createHash("sha256").update(b).digest("hex");
const binary = digest(readFileSync(driver));
const read = (p) => JSON.parse(readFileSync(p));
const record = (p, v) =>
  writeFileSync(p, JSON.stringify(v), { mode: 0o600, flag: "wx" });
const catalog = read(new URL("./members.json", import.meta.url));
const request = async (id, body, auth = true) => {
  const headers = { Accept: "application/json" };
  if (auth) headers.Authorization = "Bearer " + process.env.BPIM_TOKEN;
  if (body) headers["Content-Type"] = "application/json";
  const response = await fetch(service + id, {
    method: body ? "POST" : "GET",
    headers,
    body: body && JSON.stringify(body),
    redirect: "error",
    signal: AbortSignal.timeout(25000),
  });
  return {
    status: response.status,
    body: await response.json(),
    tag: response.headers.get("etag"),
  };
};
async function verifyTransport(api) {
  const profile = await api("probe");
  assert.equal(profile.driver_version, "1.0.0");
  assert.equal(profile.backend_version, "1.0.0");
  assert.equal(profile.provider, "bpim.casefile");
  const installed = await request(
    "sys/packages/bpim.casefile/catalog",
    null,
    false,
  );
  assert.equal(installed.status, 200);
  const pkg = installed.body.body;
  assert.deepEqual(pkg, profile.manifest);
  assert.equal(digest(JSON.stringify(pkg)), catalog.catalog);
  const records = await request(
    "sys/packages/bpim.casefile/reflect/-/call",
    { arguments: {}, idempotencyKey: "public-description" },
    false,
  );
  assert.equal(records.status, 200);
  const reflected = records.body.outcome.value;
  assert.equal(reflected.length, catalog.operations.length);
  const observed = [];
  for (const [index, item] of pkg.members.entries()) {
    const reference = catalog.operations[index];
    assert.equal(item.name, reference.name);
    assert.equal(item.rev, reference.rev);
    const raw = await request(item.id, null, false);
    assert.equal(raw.status, 200);
    assert.equal(raw.tag, '"' + reference.rev + '"');
    assert.deepEqual(raw.body.body, reflected[index]);
    assert.equal(raw.body.id.rev, item.rev);
    assert.equal(reference.arguments, digest(JSON.stringify(item.arguments)));
    assert.equal(reference.response, digest(JSON.stringify(item.success)));
    assert.equal(reference.guard, digest(JSON.stringify(item.guard)));
    assert.equal(reference.example, digest(JSON.stringify(item.example)));
    assert.equal(item.safe, reflected[index].safe);
    assert.equal(reflected[index].memberName, item.name);
    assert.deepEqual(
      Object.keys(item.example.request.arguments).sort(),
      Object.keys(item.arguments.properties).sort(),
    );
    observed.push({
      name: item.name,
      rev: item.rev,
      signature: digest(JSON.stringify(raw.body.body)),
      example: digest(JSON.stringify(item.example)),
      http: raw.status,
    });
  }
  assert.deepEqual(observed, catalog.declarations);
  return {
    observed,
    driver: profile.driver_version,
    identity: binary,
    revision: profile.source_revision,
    version: pkg.version,
  };
}
async function rehearse() {
  const file = at("prior");
  const locator = at("reader.locator");
  const peer = session(driver, inputs, {}, 60000);
  const call = peer.request;
  try {
    if (phase === "down") {
      await assert.rejects(
        fetch(service, { signal: AbortSignal.timeout(3000) }),
        (e) => e.cause?.code === "ECONNREFUSED",
      );
      assert.equal(await call("probe", {}, true), "provider_error");
      await peer.stop(false);
      return;
    }
    const wire = await verifyTransport(call);
    if (phase === "first") {
      const foreign = session(driver, inputs, {
        STORY_REQUIRE_REVISION: "0".repeat(64),
      });
      try {
        assert.equal(await foreign.request("probe", {}, true), "incompatible");
        assert.equal(
          await foreign.request(
            "open",
            { mode: "create", locator: at("not-created") },
            true,
          ),
          "incompatible",
        );
        await foreign.stop(false);
      } finally {
        foreign.kill();
      }
      const intent = {
        arguments: {
          title: "local-sentinel-" + read(resolve(scratch, "../began")).nonce,
        },
        idempotencyKey: "paired-create",
      };
      const create = async (q) =>
        request("sys/packages/bpim.casefile/provision/-/call", q);
      const one = await create(intent),
        two = await create(intent);
      assert.equal(one.status, 200);
      assert.equal(two.status, 200);
      const resource = one.body.outcome.value;
      assert.deepEqual(resource, two.body.outcome.value);
      const changed = await create({
        ...intent,
        arguments: { title: "Different synthetic title" },
      });
      assert.equal(changed.status, 409);
      assert.equal(changed.body.outcome.error.code, "request-conflict");
      const own = await call("open", { mode: "create", locator });
      const snap = await call("inspect");
      assert.equal(snap.store, own.store);
      assert.notEqual(snap.store, resource.id);
      assert.equal(snap.generation, own.generation);
      assert.ok(snap.cursor > 0 && Object.keys(snap.heads).length);
      record(file, {
        wire,
        snap,
        resource,
        intent,
        store: own.store,
        process: peer.pid,
        backend: process.env.GATE_SERVICE_PID,
        statuses: [one.status, two.status, changed.status],
        error: changed.body.outcome.error.code,
        repeated: same(one.body.outcome.value, two.body.outcome.value),
      });
    } else {
      assert.equal(phase, "again");
      const prior = read(file);
      assert.deepEqual(wire, prior.wire);
      assert.notEqual(peer.pid, prior.process);
      assert.notEqual(process.env.GATE_SERVICE_PID, prior.backend);
      const opened = await call("open", { mode: "live", locator });
      assert.equal(opened.store, prior.store);
      const current = await call("inspect");
      assert.deepEqual(current, prior.snap);
      const fresh = await request("sys/packages/bpim.casefile/open/-/call", {
        arguments: { id: prior.resource.id },
        idempotencyKey: "lookup-prior",
      });
      assert.equal(fresh.status, 200);
      assert.deepEqual(fresh.body.outcome.value, prior.resource);
      const listing = await request("sys/packages/bpim.casefile/list/-/call", {
        arguments: {},
        idempotencyKey: "visible-cases",
      });
      assert.equal(listing.status, 200);
      assert.deepEqual(
        listing.body.outcome.value.map((x) => x.id).sort(),
        [prior.resource.id, prior.store].sort(),
      );
      const replay = await request(
        "sys/packages/bpim.casefile/provision/-/call",
        prior.intent,
      );
      assert.equal(replay.status, 200);
      assert.deepEqual(replay.body.outcome.value, prior.resource);
      assert.deepEqual(await call("inspect"), prior.snap);
      record(at("observations"), {
        ...wire,
        first: prior.backend,
        second: process.env.GATE_SERVICE_PID,
        provision: prior.statuses,
        conflict: prior.error,
        repeat: prior.repeated,
        replay: same(replay.body.outcome.value, prior.resource),
        opened: fresh.status,
        listed: listing.body.outcome.value.length,
        readBack: same(fresh.body.outcome.value, prior.resource),
        durable: same(current, prior.snap),
        generation: current.generation,
        heads: Object.keys(current.heads).length,
        cursor: current.cursor,
        server: digest(
          readFileSync("/proc/" + process.env.GATE_SERVICE_PID + "/exe"),
        ),
      });
    }
    await peer.stop();
  } finally {
    peer.kill();
  }
}
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
await rehearse().catch((e) => {
  console.error(
    "live check refused",
    e.code ?? "error",
    e.stack?.match(/live\.mjs:\d+/g)?.slice(0, 2),
  );
  process.exitCode = 1;
});
