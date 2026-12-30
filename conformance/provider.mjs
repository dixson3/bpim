// The upstream CLI's provision hook. The kit chooses when to interrupt the
// subject and performs its own post-restart point reads. No result is supplied.
import assert from 'node:assert/strict';
import { access, writeFile } from 'node:fs/promises';
import { setTimeout as delay } from 'node:timers/promises';

export async function provision() {
  const scope = process.env.BPIM_PROFILE_URL;
  const token = process.env.BPIM_SECRET;
  assert(scope && token && scope === process.env.reader);
  return {
    scope,
    authorization: `Bearer ${token}`,
    async restart() {
      await writeFile('.h/restart.request', 'restart', { flag: 'wx', mode: 0o600 });
      for (let i = 0; i < 500; i++) {
        try {
          await access('.h/restart.ready');
          return;
        } catch (err) {
          if (err.code !== 'ENOENT') throw err;
          await delay(50);
        }
      }
      throw Error('No durable restart acknowledgment');
    },
  };
}
