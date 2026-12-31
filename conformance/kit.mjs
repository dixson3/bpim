// Run the pin's public entry point. Timestamp each upstream progress callback
// with the current byte position in the subject's independent access stream.
import { statSync, appendFileSync } from 'node:fs';
import { main } from '../.h/b/scripts/current-provider-kit.mjs';

const stderr = process.stderr.write.bind(process.stderr);
process.stderr.write = (chunk, ...args) => {
  try {
    const { progress: p } = JSON.parse(String(chunk));
    if (p?.id || p?.obligation) {
      appendFileSync('.h/steps', `${p.id ?? p.obligation}\t${statSync('.h/observations').size}\n`);
    }
  } catch (err) {
    if (!(err instanceof SyntaxError)) throw err;
  }
  return stderr(chunk, ...args);
};
process.exitCode = await main();
