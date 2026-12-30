// Finds package installs in a command line.
import { pythonInstall } from './python-installs.js';
import { commands } from './shell.js';

const VALUE_FLAGS = new Set(['--prefix', '-C', '--dir', '--cwd', '--registry', '--tag', '--cache', '--location', '--globalconfig', '--workspace', '--filter', '-F', '--userconfig', '--omit', '--include', '--loglevel', '-p', '--package', '--call']);
const TOOL_VALUE_FLAGS = { npm: /^-[wc]$/, bun: /^-c$/ }; // in pnpm and yarn, -w and -c take no value
const ADD = {
  npm: /^(?:i|in|ins|inst|insta|instal|install|isnt|isnta|isntal|isntall|add|ci|clean-install|ic|install-clean|install-test|it|update|up|upgrade|udpate)$/,
  pnpm: /^(?:i|install|add|update|up|upgrade)$/, yarn: /^(?:install|add|up|upgrade)$/, bun: /^(?:i|install|add|a|update)$/,
};
const RUN = { npm: /^(?:exec|x)$/, pnpm: /^(?:dlx|exec)$/, yarn: /^dlx$/, bun: /^x$/ };
const CREATE = /^(?:create|init|innit)$/;

const createName = (s) => {
  const m = /^(@[^/@]+)(?:\/([^@]+))?(@.*)?$/.exec(s);
  if (m) return `${m[1]}/${m[2] ? `create-${m[2]}` : 'create'}${m[3] ?? ''}`;
  return `create-${s}`;
};

/** Package installs in a command line: [{tool, specs, project, run, dir, registry}]. Python ones also have python and files. */
export function installs(line) {
  const found = [];
  let dir = null;
  for (const { words, env } of commands(line)) {
    let [tool, ...rest] = words;
    if (tool === 'cd') { dir = rest[0] ?? '~'; continue; }
    if (tool === 'npx' || tool === 'pnpx' || tool === 'bunx') { rest = ['x', ...rest]; tool = { npx: 'npm', pnpx: 'pnpm', bunx: 'bun' }[tool]; if (tool === 'pnpm') rest[0] = 'dlx'; }
    const given = env.via ? words.map((w) => (w === '{}' ? '$()' : w)).concat(words.some((w) => w.includes('{}')) ? [] : '$()') : words; // xargs adds the names
    const python = pythonInstall(given, env);
    if (python) { found.push({ ...python, dir: python.dir ?? dir }); continue; }
    if (/^(?:cargo|gem|go)$/.test(tool) && /^(?:install|add|get)$/.test(rest[0] ?? '')) { found.push({ tool, other: true }); continue; }
    if (!ADD[tool]) continue;
    const pos = [], flags = {};
    let running = false;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (/^\d*>>?|^&>|^</.test(a)) { if (/[<>]$/.test(a)) i++; continue; }
      if (a.startsWith('-') && a !== '-') {
        const [k, v] = a.split(/=(.*)/s);
        if (k === '--' ) continue;
        const val = v ?? (VALUE_FLAGS.has(k) || TOOL_VALUE_FLAGS[tool]?.test(k) ? rest[++i] : true);
        (flags[k] ??= []).push(val);
        continue;
      }
      pos.push(a);
      if (pos.length === 1) running = Boolean(RUN[tool]?.test(a));
      else if (running) break; // the rest belongs to the program being run
    }
    let [verb, ...specs] = pos;
    if (tool === 'yarn' && verb === 'global') [verb, ...specs] = specs;
    if (tool === 'yarn' && verb === 'workspace') [, verb, ...specs] = specs;
    if (env.via && (specs.includes('{}') || !rest.some((a) => a.includes('{}')))) specs = [...specs.filter((s) => s !== '{}'), '$()']; // xargs adds the names
    const at = flags['--prefix']?.[0] ?? flags['-C']?.[0] ?? flags['--dir']?.[0] ?? flags['--cwd']?.[0] ?? dir;
    const registry = flags['--registry']?.[0];
    const base = { tool, dir: at, registry };
    if (verb === undefined) { if (tool === 'yarn' && !flags['--version'] && !flags['-v'] && !flags['--help']) found.push({ ...base, specs: [], project: true }); continue; }
    if (RUN[tool]?.test(verb)) {
      const extra = [...(flags['-p'] ?? []), ...(flags['--package'] ?? [])].filter((x) => x !== true);
      if (extra.length || specs.length) found.push({ ...base, specs: extra.length ? extra : [specs[0]], run: true });
    } else if (CREATE.test(verb)) {
      if (specs.length && !(tool === 'npm' && /^(?:-|$)/.test(specs[0]))) found.push({ ...base, specs: [createName(specs[0])], run: true });
    } else if (ADD[tool].test(verb)) {
      const update = /^up|^ud/.test(verb);
      found.push(specs.length && !update ? { ...base, specs } : { ...base, specs: [], project: true });
    }
  }
  return found;
}
