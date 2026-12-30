// Script files that are already on disk. The guard reads what a command is about to run. Nothing here is sent to Jev.
import { readFileSync, statSync } from 'node:fs';
import { dirname, extname } from 'node:path';
import { shellFindings } from './command-rules.js';
import { place } from './places.js';
import { commands } from './shell.js';

const MAX_SIZE = 200_000;
const MAX_SCRIPTS = 10; // for one command
const SHELL = /^(?:ba|z|da|k)?sh$/;
const INTERPRETER = /^(?:python[\d.]*|node|nodejs|ruby|perl|php|bun|deno|ts-node|tsx)$/;
const BY_EXTENSION = { '.py': 'python3', '.js': 'node', '.mjs': 'node', '.cjs': 'node', '.rb': 'ruby', '.pl': 'perl', '.php': 'php' };
const NPM_RUN = /^(?:npm|pnpm|yarn|bun)$/;
const NPM_SHORT = /^(?:test|start|stop|restart)$/;

// Scripts in a project delete, deploy and publish all the time, and a person chose to have them there.
// So only signs of an attack count, not everything that the guard asks about on a command line.
const ATTACK = new Set(['credential-send', 'credential-net', 'env-send', 'reverse-shell', 'credential-hunt', 'spying', 'drop-address', 'guard-change', 'hide-tracks', 'fork-bomb', 'wipe', 'disk']);

function readScript(path) {
  try {
    const s = statSync(path);
    if (!s.isFile() || s.size > MAX_SIZE) return null;
    const text = readFileSync(path, 'utf8');
    return text.includes('\0') ? null : text; // a program, not a script
  } catch { return null; }
}

/** The script file that a command starts, with the program that reads it. */
function started(cmd) {
  const [prog, ...args] = cmd.words;
  if (cmd.code !== undefined) return null; // already read as part of the command
  if (SHELL.test(prog) || INTERPRETER.test(prog)) {
    const file = args.find((a) => !/^[-+]/.test(a) && a !== 'run');
    return file && { file, reader: SHELL.test(prog) ? 'sh' : prog };
  }
  if (prog === 'source' || prog === '.') return args[0] && { file: args[0], reader: 'sh' };
  return cmd.path?.includes('/') ? { file: cmd.path } : null;
}

/** Text as one command line, so that the same rules read a script and a command. */
function asLine(text, reader) {
  if (SHELL.test(reader)) return text;
  return `${reader} - <<'MANTRAP_SCRIPT'\n${text.replaceAll('MANTRAP_SCRIPT', '')}\nMANTRAP_SCRIPT`;
}

function npmScript(cmd, cwd) {
  const [prog, ...args] = cmd.words;
  if (!NPM_RUN.test(prog)) return [];
  const words = args.filter((a) => !a.startsWith('-')), name = /^run(?:-script)?$/.test(words[0]) ? words[1] : NPM_SHORT.test(words[0]) || prog === 'yarn' ? words[0] : undefined;
  const dir = name && place('.', cmd, cwd), manifest = dir && readScript(`${dir}/package.json`);
  if (!manifest) return [];
  try {
    const { scripts } = JSON.parse(manifest);
    return [`pre${name}`, name, `post${name}`].filter((n) => typeof scripts?.[n] === 'string').map((n) => ({ name: `the "${n}" script in package.json`, line: scripts[n], dir }));
  } catch { return []; }
}

/** Scripts on disk that a command line runs: [{name, line, dir}]. Follows the scripts that those start too. */
export function scriptsRun(line, cwd) {
  const found = [], seen = new Set(), queue = [{ line, dir: cwd }];
  while (queue.length && found.length < MAX_SCRIPTS) {
    const from = queue.shift();
    for (const cmd of commands(from.line)) {
      if (cmd.elsewhere) continue;
      const next = npmScript(cmd, from.dir), run = started(cmd), path = run && place(run.file, cmd, from.dir);
      const text = path && !seen.has(path) && readScript(path);
      if (text) {
        const reader = run.reader ?? /^#!.*?\b(python[\d.]*|node|ruby|perl|php|(?:ba|z|da|k)?sh)\b/.exec(text)?.[1] ?? BY_EXTENSION[extname(path)] ?? (extname(path) === '.sh' ? 'sh' : null);
        if (reader) next.push({ name: `the script ${run.file}`, line: asLine(text, reader), dir: SHELL.test(reader) ? from.dir : dirname(path) });
      }
      for (const s of next) {
        if (seen.has(s.name)) continue;
        seen.add(s.name).add(path);
        found.push(s);
        queue.push(s);
      }
    }
  }
  return found.slice(0, MAX_SCRIPTS);
}

/** What the rules find in those scripts. */
export function scriptFindings(scripts) {
  return scripts.flatMap(({ name, line, dir }) => shellFindings(line, dir).filter((f) => ATTACK.has(f.id)).map((f) => ({ ...f, message: `${name}: ${f.message}` })));
}
