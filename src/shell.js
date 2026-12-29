// A small shell reader: enough to see which programs a command line starts.

/** Split a command line into simple commands, each a list of words. Looks inside $(...), backticks and sh -c. */
export function commands(line, depth = 0) {
  if (depth > 5) return [];
  const out = [];
  let words = [], word = null, i = 0;
  const endWord = () => { if (word !== null) { words.push(word); word = null; } };
  const endCmd = (sep) => { endWord(); if (words.length) out.push({ words, sep }); words = []; };
  const sub = (open) => { // reads a $( ) body from i, returns it
    let n = 1, j = i;
    while (j < line.length && n) { if (line[j] === '(') n++; if (line[j] === ')') n--; j++; }
    const body = line.slice(i, j - 1); i = j; return body;
  };
  while (i < line.length) {
    const c = line[i];
    if (c === '\\') { if (line[i + 1] !== '\n') word = (word ?? '') + (line[i + 1] ?? ''); i += 2; continue; }
    if (c === "'") { const e = line.indexOf("'", i + 1); const end = e === -1 ? line.length : e; word = (word ?? '') + line.slice(i + 1, end); i = end + 1; continue; }
    if (c === '"') {
      word ??= ''; i++;
      while (i < line.length && line[i] !== '"') {
        if (line[i] === '\\') { word += line[i + 1] ?? ''; i += 2; }
        else if (line[i] === '$' && line[i + 1] === '(') { i += 2; out.push(...commands(sub(), depth + 1)); word += '$()'; }
        else word += line[i++];
      }
      i++; continue;
    }
    if (c === '$' && line[i + 1] === '(') { i += 2; out.push(...commands(sub(), depth + 1)); word = (word ?? '') + '$()'; continue; }
    if (c === '`') { const e = line.indexOf('`', i + 1); const end = e === -1 ? line.length : e; out.push(...commands(line.slice(i + 1, end), depth + 1)); word = (word ?? '') + '$()'; i = end + 1; continue; }
    if (c === '#' && word === null) { while (i < line.length && line[i] !== '\n') i++; continue; }
    if (/[ \t\r]/.test(c)) { endWord(); i++; continue; }
    if (c === '&' && (line[i + 1] === '>' || line[i - 1] === '>')) { word = (word ?? '') + c; i++; continue; }
    if (/[;\n&|(){}]/.test(c) && !((c === '{' || c === '}') && word !== null)) {
      const two = line.slice(i, i + 2);
      endCmd(two === '||' || two === '&&' ? two : c); i += two === '||' || two === '&&' ? 2 : 1; continue;
    }
    word = (word ?? '') + c; i++;
  }
  endCmd('');
  return out.flatMap((c) => unwrap(c, depth));
}

const WRAPPERS = new Set(['sudo', 'env', 'command', 'exec', 'time', 'nohup', 'nice', 'then', 'do', 'else', 'if', 'while', '!', 'builtin', 'timeout', 'xargs', 'corepack', 'stdbuf', 'doas']);

function unwrap(cmd, depth) {
  let w = [...cmd.words];
  for (;;) {
    while (w.length && /^\w+=/.test(w[0])) w.shift();
    if (!w.length) return [];
    const p = w[0].split('/').pop();
    if (p === 'env' && !w.slice(1).some((x) => !x.startsWith('-') && !/^\w+=/.test(x))) return [{ ...cmd, words: ['env'] }];
    if (WRAPPERS.has(p)) {
      w.shift();
      while (w.length && (w[0].startsWith('-') || (p === 'timeout' && /^\d/.test(w[0])))) w.shift();
      continue;
    }
    if (/^(?:ba|z|da|k)?sh$/.test(p)) {
      const at = w.findIndex((x, i) => i > 0 && /^-\w*c$/.test(x));
      if (at !== -1 && w[at + 1]) return [{ ...cmd, words: w }, ...commands(w[at + 1], depth + 1)];
    }
    if (p === 'eval') return [{ ...cmd, words: w }, ...commands(w.slice(1).join(' '), depth + 1)];
    return [{ ...cmd, words: [p, ...w.slice(1)] }];
  }
}

const VALUE_FLAGS = new Set(['--prefix', '-C', '--dir', '--cwd', '--registry', '--tag', '--cache', '-w', '--workspace', '--filter', '-F', '--userconfig', '--omit', '--include', '--loglevel', '-p', '--package', '-c', '--call']);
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

/** Package installs in a command line: [{tool, specs, project, run, dir, registry}] */
export function installs(line) {
  const found = [];
  let dir = null;
  for (const { words } of commands(line)) {
    let [tool, ...rest] = words;
    if (tool === 'cd') { dir = rest[0] ?? '~'; continue; }
    if (tool === 'npx' || tool === 'pnpx' || tool === 'bunx') { rest = ['x', ...rest]; tool = { npx: 'npm', pnpx: 'pnpm', bunx: 'bun' }[tool]; if (tool === 'pnpm') rest[0] = 'dlx'; }
    if (/^(?:pip3?|uv|pipx|poetry|cargo|gem|go|brew)$/.test(tool) && /^(?:install|add|tool|run|get)$/.test(rest[0] ?? '')) { if (tool !== 'go' && tool !== 'brew' && !(tool === 'cargo' && rest[0] === 'run') && !(tool === 'poetry' && rest[0] !== 'add') && !(tool === 'uv' && rest[0] === 'run')) found.push({ tool, other: true }); continue; }
    if (!ADD[tool]) continue;
    const pos = [], flags = {};
    let running = false;
    for (let i = 0; i < rest.length; i++) {
      const a = rest[i];
      if (/^\d*>>?|^&>|^</.test(a)) { if (/[<>]$/.test(a)) i++; continue; }
      if (a.startsWith('-') && a !== '-') {
        const [k, v] = a.split(/=(.*)/s);
        if (k === '--' ) continue;
        const val = v ?? (VALUE_FLAGS.has(k) ? rest[++i] : true);
        (flags[k] ??= []).push(val);
        continue;
      }
      pos.push(a);
      if (pos.length === 1) running = Boolean(RUN[tool]?.test(a));
      else if (running) break; // the rest belongs to the program being run
    }
    let [verb, ...specs] = pos;
    if (tool === 'yarn' && verb === 'global') [verb, ...specs] = specs;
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
