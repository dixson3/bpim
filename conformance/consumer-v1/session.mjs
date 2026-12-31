import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { once } from "node:events";
import { resolve } from "node:path";

export function session(driver, inputs, env = {}, deadline = 20000, archive) {
  const child = spawn(
    resolve(driver),
    archive ? ["--offline", resolve(archive)] : [],
    {
      stdio: ["pipe", "pipe", "inherit"],
      env: archive
        ? env
        : { ...process.env, STORY_INPUTS: resolve(inputs), ...env },
    },
  );
  const exited = once(child, "exit");
  const lines = createInterface({ input: child.stdout })[
    Symbol.asyncIterator
  ]();
  let id = 0;
  async function bounded(promise) {
    let timer;
    try {
      return await Promise.race([
        promise,
        new Promise((_, reject) => {
          timer = setTimeout(() => {
            child.kill("SIGKILL");
            reject(new Error("driver deadline"));
          }, deadline);
        }),
      ]);
    } finally {
      clearTimeout(timer);
    }
  }
  async function request(op, args = {}, refusal = false, number = ++id) {
    child.stdin.write(
      JSON.stringify({ version: 1, op, id: number, args }) + "\n",
    );
    const line = await bounded(lines.next());
    assert.equal(line.done, false, `early EOF on ${op}`);
    const reply = JSON.parse(line.value);
    assert.equal(reply.version, 1);
    assert.equal(reply.id, number);
    assert.equal(
      reply.ok,
      !refusal,
      `${op} ${reply.error?.code ?? "unexpected success"}`,
    );
    if (refusal) {
      assert.ok(reply.error.code);
      return reply.error.code;
    }
    return reply.result;
  }
  async function loseReply(op, args) {
    child.stdin.write(
      JSON.stringify({ version: 1, op, id: ++id, args }) + "\n",
    );
    // Intercept the complete frame before parsing or delivering any receipt.
    const frame = await bounded(lines.next());
    assert.equal(frame.done, false);
    child.stdin.end();
    assert.deepEqual(await bounded(exited), [0, null]);
  }
  async function stop(close = true) {
    if (close) await request("close");
    child.stdin.end();
    assert.equal((await bounded(lines.next())).done, true);
    assert.deepEqual(await bounded(exited), [0, null]);
  }
  return {
    request,
    stop,
    loseReply,
    pid: child.pid,
    kill: () => child.kill("SIGKILL"),
  };
}
