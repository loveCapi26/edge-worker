// Capi own server on any machine with Node 24+: the launcher.
// Run:  npm install  &&  node node/server.ts      (settings: the top of node/main.ts)
//
// It starts the newest code it has: the built-in one (main.ts), or a newer version the owner's app
// handed over (signed, checked by the server, written to node/next). A new version that does not
// start, or falls within 30 s, is marked bad and the built-in one runs instead.
import fs from 'node:fs';
import nodePath from 'node:path';
import { pathToFileURL } from 'node:url';
import { SERVER_VERSION } from '../src/hub.ts';

const NEXT = nodePath.join(import.meta.dirname, 'next');
const STATE = nodePath.join(NEXT, 'state.json');
type State = { version?: number; trying?: number; ok?: number; bad?: number };

function readState(): State {
  try {
    return JSON.parse(fs.readFileSync(STATE, 'utf8'));
  } catch {
    return {};
  }
}
const writeState = (s: State) => fs.writeFileSync(STATE, JSON.stringify(s));

async function start(): Promise<void> {
  const s = readState();
  const v = s.version ?? 0;
  const file = nodePath.join(NEXT, 'server.mjs');
  const usable = v > SERVER_VERSION && s.bad !== v && fs.existsSync(file);
  // Tried before and never reached 30 s: it is broken, keep the built-in one.
  if (usable && s.trying === v && s.ok !== v) {
    writeState({ ...s, bad: v, trying: undefined });
    console.log(`Capi server: version ${v} did not stay up, back to ${SERVER_VERSION}`);
  } else if (usable) {
    writeState({ ...s, trying: v });
    try {
      await import(pathToFileURL(file).href);
      setTimeout(() => writeState({ ...readState(), ok: v, trying: undefined }), 30_000).unref();
      return;
    } catch (e) {
      writeState({ ...s, bad: v, trying: undefined });
      console.log(`Capi server: version ${v} failed to start (${String(e)}), back to ${SERVER_VERSION}`);
    }
  }
  await import('./main.ts');
}

await start();
