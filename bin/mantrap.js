#!/usr/bin/env node
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { hookRun } from '../src/cli/hook-run.js';
import { setHook } from '../src/cli/hook-settings.js';
import { localModel } from '../src/cli/local-model.js';
import { report } from '../src/cli/report.js';
import { scan } from '../src/cli/scan.js';
import { update } from '../src/cli/update.js';
import { listStatus } from '../src/scanner/openssf.js';
import { loadEnv } from '../src/shared/env.js';
import { backend } from '../src/shared/jev.js';

loadEnv();

const HELP = `mantrap checks npm and Python packages before they are installed, and what a coding agent reads and runs.

  mantrap scan <package>...   scan npm packages and everything they depend on
  mantrap scan pypi:<name>... scan Python packages, for example pypi:flask or pypi:flask==3.1.0
  mantrap scan                scan the project in this folder
      --json                  print the full result as JSON
      --all                   list every finding, including minor ones
  mantrap hook [--user]       turn on the guard for Claude Code in this project (or everywhere)
  mantrap unhook [--user]     turn it off
  mantrap local-model         an optional model that checks local files on this machine (install, remove, status)
  mantrap report              every finding so far, as Markdown
  mantrap update              download OpenSSF's malware list (about 50 MB, needed once)
  mantrap status              show whether Jev is on, and the age of that list

Nothing in a scanned package is ever run.`;

const [cmd, ...rest] = process.argv.slice(2);
const self = fileURLToPath(import.meta.url);
const options = { self, flags: new Set(rest.filter((a) => a.startsWith('--'))), names: rest.filter((a) => !a.startsWith('--')) };

const status = () => { const b = backend(); console.log(b ? `Jev is on, through ${b.name} (${b.model}).` : `Jev is off. Put TYPESAFE_API_KEY=your-key in the .env file in ${resolve(dirname(self), '..')} to turn it on. Fixed rules still run.`); console.log(listStatus()); return 0; };

const help = [cmd, ...rest].some((a) => a === '--help' || a === '-h') || cmd === 'help';
const run = !help && {
  scan: () => scan(options),
  hook: () => setHook(true, options),
  unhook: () => setHook(false, options),
  'hook-run': hookRun,
  'local-model': () => localModel(options),
  report,
  update,
  status,
}[cmd];
process.exitCode = run ? await run() : (console.log(HELP), cmd && !help ? 1 : 0);
