// Reads settings from the .env file in Installgate's own folder. It never reads one from the folder being
// worked in, because a project you downloaded could use that to redirect your key.
import { readFileSync } from 'node:fs';
import { parseEnv } from 'node:util';

const ALLOWED = ['TYPESAFE_API_KEY', 'OPENROUTER_API_KEY', 'INSTALLGATE_JEV', 'INSTALLGATE_JEV_MODEL'];

/** Fills in allowed settings that are not already set. Returns the names it filled in, never the values. */
export function loadEnv(file = new URL('../../.env', import.meta.url), env = process.env) {
  let found;
  try { found = parseEnv(readFileSync(file, 'utf8')); } catch { return []; }
  return ALLOWED.filter((k) => !env[k] && found[k]?.trim()).map((k) => { env[k] = found[k].trim(); return k; });
}
