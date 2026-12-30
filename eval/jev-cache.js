// Asks Jev, and keeps the answers in a file, so that repeating a test only sends what changed.
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, readFileSync } from 'node:fs';
import { ask, backend } from '../src/shared/jev.js';

const TRIES = 3;
const file = process.env.JEV_CACHE;
const known = new Map(file && existsSync(file) ? readFileSync(file, 'utf8').split('\n').filter(Boolean).map(JSON.parse) : []);
export const count = { asked: 0, failed: 0 };

/** Like ask(), but patient. Set JEV_CACHE to a file path to keep the answers. */
export async function askCached(state, questions) {
  const key = createHash('sha256').update(JSON.stringify([backend()?.model, state, questions])).digest('hex');
  if (known.has(key)) return known.get(key);
  for (let i = 0; i < TRIES; i++) {
    const p = await ask(state, questions, { timeout: 20_000 });
    if (!p) continue;
    count.asked++;
    known.set(key, p);
    if (file) appendFileSync(file, `${JSON.stringify([key, p])}\n`);
    return p;
  }
  count.failed++;
  return null;
}
