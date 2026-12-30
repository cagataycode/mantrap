// Adds the guard to Claude Code's settings, or removes it.
import { copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { delimiter, dirname, join } from 'node:path';

const settingsFile = (flags) => flags.has('--user') ? join(homedir(), '.claude', 'settings.json') : join(process.cwd(), '.claude', 'settings.local.json');
// The project was called Installgate until 30 December 2026, so older settings may still name it.
const ours = (h) => h.args?.includes('hook-run') && h.args.some((a) => /(?:mantrap|installgate)\.js$/.test(a));

// Prefer the link on PATH, such as /opt/homebrew/bin/node: the real path changes when Node is upgraded.
function nodePath() {
  const real = realpathSync(process.execPath);
  for (const dir of (process.env.PATH ?? '').split(delimiter)) {
    try { if (dir.startsWith('/') && realpathSync(join(dir, 'node')) === real) return join(dir, 'node'); } catch { /* not here */ }
  }
  return process.execPath;
}

export function setHook(on, { flags, self }) {
  const file = settingsFile(flags);
  let s = {};
  if (existsSync(file)) {
    try { s = JSON.parse(readFileSync(file, 'utf8')); } catch { console.error(`${file} is not valid JSON, so it was left alone.`); return 1; }
    copyFileSync(file, `${file}.before-mantrap`);
  }
  s.hooks ??= {};
  for (const ev of ['PreToolUse', 'PostToolUse', 'PostToolUseFailure']) {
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
  console.log(`${on ? 'Turned on' : 'Turned off'} in ${file}.${on ? ' Start a new Claude Code session, and say yes if it asks whether you trust this folder: until then it ignores the guard. Then type /hooks to check that it is listed.' : ''}`);
  return 0;
}
