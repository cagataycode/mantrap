// Local files under ~/.installgate: findings log, verdict cache, per-session notes. Readable only by you.
import { appendFileSync, mkdirSync, readFileSync, writeFileSync, renameSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';

export const HOME = process.env.INSTALLGATE_HOME || join(homedir(), '.installgate');
const at = (...p) => join(HOME, ...p);

export function readJson(...p) {
  try { return JSON.parse(readFileSync(at(...p), 'utf8')); } catch { return null; }
}
export function writeJson(value, ...p) {
  const file = at(...p);
  mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
  const tmp = `${file}.${process.pid}.${Math.random().toString(36).slice(2)}`;
  writeFileSync(tmp, JSON.stringify(value), { mode: 0o600 });
  renameSync(tmp, file);
}
/** Every finding is kept, whatever its level. */
export function record(entries) {
  if (!entries.length) return;
  mkdirSync(HOME, { recursive: true, mode: 0o700 });
  const time = new Date().toISOString();
  appendFileSync(at('findings.jsonl'), entries.map((e) => JSON.stringify({ time, ...e }) + '\n').join(''), { mode: 0o600 });
}
export function readFindings() {
  try { return readFileSync(at('findings.jsonl'), 'utf8').split('\n').filter(Boolean).flatMap((l) => { try { return [JSON.parse(l)]; } catch { return []; } }); }
  catch { return []; }
}
const safe = (id) => String(id ?? 'none').replace(/[^\w-]/g, '').slice(0, 80) || 'none';
/** A damaged file counts as empty, and damaged entries are dropped. */
export function session(id) {
  const list = readJson('sessions', `${safe(id)}.json`)?.untrusted;
  return { untrusted: Array.isArray(list) ? list.filter((u) => typeof u?.excerpt === 'string' && typeof u.time === 'number') : [] };
}
export const saveSession = (id, s) => writeJson(s, 'sessions', `${safe(id)}.json`);
