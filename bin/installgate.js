#!/usr/bin/env node
import { readFileSync, writeFileSync, mkdirSync, existsSync, copyFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { before, after, runScan } from '../src/guard.js';
import { backend } from '../src/jev.js';
import { loadEnv } from '../src/env.js';
import { readFindings, HOME } from '../src/store.js';
import { visible } from '../src/text.js';

loadEnv();

const HELP = `installgate checks npm packages before they are installed, and what a coding agent reads and runs.

  installgate scan <package>...   scan packages and everything they depend on
  installgate scan                scan the project in this folder
      --json                      print the full result as JSON
      --all                       list every finding, including minor ones
  installgate hook [--user]       turn on the guard for Claude Code in this project (or everywhere)
  installgate unhook [--user]     turn it off
  installgate report              every finding so far, as Markdown
  installgate status              show whether Jev is on

Nothing in a scanned package is ever run.`;

const [cmd, ...rest] = process.argv.slice(2);
const flags = new Set(rest.filter((a) => a.startsWith('--')));
const names = rest.filter((a) => !a.startsWith('--'));
const self = fileURLToPath(import.meta.url);
const LABEL = { ok: 'OK', review: 'REVIEW', block: 'BLOCK' };

async function scan() {
  const { report, error } = await runScan(names.length ? { specs: names } : { project: process.cwd() }, 10 * 60_000);
  if (error) { console.error(`Could not scan: ${error}`); return 3; }
  if (flags.has('--json')) console.log(JSON.stringify(report, null, 2));
  else {
    const order = { block: 0, review: 1, ok: 2 };
    for (const p of report.packages.sort((a, b) => order[a.verdict] - order[b.verdict])) {
      const shown = p.findings.filter((f) => flags.has('--all') || f.level !== 'info');
      if (p.verdict === 'ok' && !p.direct && !(flags.has('--all') && shown.length)) continue;
      console.log(`${LABEL[p.verdict].padEnd(7)} ${p.name}@${p.version}${typeof p.jev === 'number' ? `  Jev: ${Math.round(p.jev * 100)}%` : ''}`);
      for (const f of shown) {
        console.log(`        ${f.level}: ${f.message}${f.file ? ` (${visible(f.file)}${f.line ? `:${f.line}` : ''})` : ''}`);
        if (f.excerpt) console.log(`          ${f.excerpt.slice(0, 160)}`);
      }
    }
    for (const p of report.problems) console.log(`NOTE    ${p}`);
    if (report.note) console.log(`NOTE    ${report.note}`);
    const n = (v) => report.packages.filter((p) => p.verdict === v).length;
    console.log(`\n${report.packages.length} packages scanned: ${n('block')} blocked, ${n('review')} to review, ${n('ok')} ok. ${report.jev ? 'Fixed rules and Jev.' : 'Fixed rules only; Jev is off.'}`);
  }
  return { ok: 0, review: 1, block: 2 }[report.verdict];
}

const settingsFile = () => flags.has('--user') ? join(homedir(), '.claude', 'settings.json') : join(process.cwd(), '.claude', 'settings.local.json');
const ours = (h) => h.args?.includes('hook-run') && h.args.some((a) => String(a).endsWith('installgate.js'));

// Prefer the link on PATH, such as /opt/homebrew/bin/node: the real path changes when Node is upgraded.
function nodePath() {
  const real = realpathSync(process.execPath);
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    try { if (dir.startsWith('/') && realpathSync(join(dir, 'node')) === real) return join(dir, 'node'); } catch { /* not here */ }
  }
  return process.execPath;
}

function setHook(on) {
  const file = settingsFile();
  let s = {};
  if (existsSync(file)) {
    try { s = JSON.parse(readFileSync(file, 'utf8')); } catch { console.error(`${file} is not valid JSON, so it was left alone.`); return 1; }
    copyFileSync(file, `${file}.before-installgate`);
  }
  s.hooks ??= {};
  for (const ev of ['PreToolUse', 'PostToolUse']) {
    s.hooks[ev] = (s.hooks[ev] ?? []).map((g) => ({ ...g, hooks: (g.hooks ?? []).filter((h) => !ours(h)) })).filter((g) => g.hooks.length);
    if (on) {
      s.hooks[ev].push({ matcher: ev === 'PreToolUse' ? 'Bash|Monitor|PowerShell|Write|Edit|MultiEdit|NotebookEdit|Read|WebFetch|mcp__.*' : 'Bash|Read|WebFetch|WebSearch|Grep|mcp__.*',
        hooks: [{ type: 'command', command: nodePath(), args: [self, 'hook-run'], timeout: 120, ...(ev === 'PreToolUse' ? { onFailure: 'block' } : {}) }] });
    }
    if (!s.hooks[ev].length) delete s.hooks[ev];
  }
  if (!Object.keys(s.hooks).length) delete s.hooks;
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(s, null, 2) + '\n');
  console.log(`${on ? 'Turned on' : 'Turned off'} in ${file}.${on ? ' Start a new Claude Code session, then type /hooks to check that it is listed.' : ''}`);
  return 0;
}

async function hookRun() {
  let input = {};
  const reply = (o) => process.stdout.write(JSON.stringify(o));
  try {
    const chunks = [];
    for await (const c of process.stdin) chunks.push(c);
    input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
    if (input.hook_event_name === 'PreToolUse') {
      const r = await before(input);
      if (r.decision) reply({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: r.decision, permissionDecisionReason: `Installgate: ${r.reason}${r.decision === 'deny' ? '\nExplain this to the user. Do not look for another way to run it.' : ''}` } });
      else if (r.notes.length) reply({ systemMessage: `Installgate: ${r.notes.join(' ')}` });
    } else if (input.hook_event_name === 'PostToolUse') {
      const note = await after(input);
      if (note) reply({ hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext: note } });
    }
    return 0;
  } catch (e) {
    // A check that failed is not a pass: hand the decision to the person.
    if (input.hook_event_name === 'PostToolUse') { reply({ systemMessage: `Installgate could not check this result: ${e.message}` }); return 0; }
    reply({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: 'ask', permissionDecisionReason: `Installgate could not check this call: ${e.message}` } });
    return 0;
  }
}

function report() {
  const rows = readFindings();
  const cell = (s) => visible(String(s ?? '')).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  console.log(`# Security findings\n\n${rows.length} recorded in ${HOME}/findings.jsonl.\n\n| Time | Level | Where | Finding | Evidence |\n| --- | --- | --- | --- | --- |`);
  for (const r of rows) console.log(`| ${r.time} | ${r.level} | ${cell(r.package ?? r.from ?? r.tool)} | ${cell(r.message)} | ${cell([r.file && `${r.file}${r.line ? `:${r.line}` : ''}`, r.excerpt ?? r.input].filter(Boolean).join(' '))} |`);
  return 0;
}

const status = () => { const b = backend(); console.log(b ? `Jev is on, through ${b.name} (${b.model}).` : `Jev is off. Put TYPESAFE_API_KEY=your-key in the .env file in ${resolve(dirname(self), '..')} to turn it on. Fixed rules still run.`); return 0; };

const run = { scan, hook: () => setHook(true), unhook: () => setHook(false), 'hook-run': hookRun, report, status }[cmd];
process.exitCode = run ? await run() : (console.log(HELP), cmd && cmd !== 'help' && cmd !== '--help' ? 1 : 0);
