// Finds the program that really runs: behind sudo, inside sh -c, after xargs, in find -exec, in a script written earlier in the line.
import { echoed } from './shell-text.js';

// Programs that start the program named after them. `values` are the options that take a value, `skip` counts other words to pass over.
const WRAPPERS = {
  sudo: { values: /^-[ughpCTUDRr]$|^--(?:user|group|host|prompt|chdir|chroot)$/ }, doas: { values: /^-[uC]$/ },
  env: { values: /^-[uC]$|^--(?:unset|chdir)$/ }, nice: { values: /^-n$/ }, ionice: { values: /^-[cnp]$/ }, timeout: { values: /^-[sk]$/, skip: 1 }, gtimeout: { values: /^-[sk]$/, skip: 1 },
  xargs: { values: /^-[InPLsdaE]$|^--(?:max-args|max-procs|max-lines|delimiter|arg-file|replace)$/ }, stdbuf: { values: /^-[ioe]$/ }, exec: { values: /^-a$/ },
  time: { values: /^-[fo]$/ }, flock: { values: /^-[wE]$/, skip: 1 }, taskset: { skip: 1 }, chrt: { skip: 1 }, chroot: { skip: 1 }, strace: { values: /^-[oeps]$/ }, caffeinate: { values: /^-[tw]$/ },
  command: {}, builtin: {}, nohup: {}, setsid: {}, corepack: {}, busybox: {}, toybox: {}, unbuffer: {}, unshare: {}, coproc: {}, parallel: { values: /^-[jnNI]$|^--jobs$/ },
  then: {}, do: {}, else: {}, elif: {}, if: {}, while: {}, until: {}, '!': {},
};
// Tools that run a program for a project or a container. The tool itself stays visible too.
const RUNNERS = [
  [/^(?:docker|podman|nerdctl)$/, /^exec$/, /^(?:-[uew]|--(?:user|env|env-file|workdir))$/, 1], [/^docker-compose$/, /^exec$/, /^(?:-[uew]|--(?:user|env|workdir|index))$/, 1],
  [/^(?:uv|poetry|pipenv|rye|pdm|hatch)$/, /^run$/, /^--(?:with|python|group|extra|env-file)$/, 0], [/^bundle$/, /^exec$/, null, 0], [/^(?:pnpm|yarn|npm|mise)$/, /^(?:exec|x)$/, null, 0],
  [/^(?:doppler|op|dotenvx|infisical)$/, /^run$/, /^(?:--(?:project|config|env-file|env)|-[pcf])$/, 0],
];
const SHELL = /^(?:ba|z|da|k|a|fi|c|tc|rba)?sh$/;
const INTERPRETER = /^(?:python[\d.]*|pypy3?|node|nodejs|bun|deno|perl|ruby|php|osascript)$/;
const INLINE = { python: /^-\w*c$/, pypy: /^-c$/, node: /^(?:-\w*[ep]|--eval|--print)$/, bun: /^(?:-e|--eval)$/, deno: /^eval$/, perl: /^-\w*[eE]$/, ruby: /^-\w*e$/, php: /^-r$/, osascript: /^-e$/ };
const MAX_TEXT = 50_000;

const base = (p) => p.split('/').pop();
const file = (p) => p.replace(/^\.\//, '');

export function unwrap(stage, ctx, again) {
  let w = [...stage.words];
  const env = [];
  const prev = stage.at ? stage.pipe[stage.at - 1].run?.at(-1) : null;
  const given = stage.redirects.findLast((r) => r.text !== undefined || r.op === '<<<');
  const input = given ? (given.op === '<<<' ? given.to : given.text) : prev?.text;
  const as = (words, more) => ({ ...stage, words: [base(words[0]), ...words.slice(1)], path: words[0], env, input, cd: ctx.cd, ...more });

  let wrapped = null;
  for (let round = 0; ; round++) {
    if (round > 30) return [as(['too-deep'])];
    let set = 0;
    while (/^\w+\+?=/.test(w[set] ?? '')) env.push(w[set++]);
    if (set) w = w.slice(set);
    if (!w.length) return env.length || stage.redirects.length ? [{ ...as([''], {}), words: wrapped === 'env' ? ['env'] : ['='], path: '=' }] : [];
    const p = base(w[0]), rule = Object.hasOwn(WRAPPERS, p) ? WRAPPERS[p] : null;
    if (!rule || (p === 'command' && /^-[vV]/.test(w[1] ?? ''))) break;
    let k = 1, skip = rule.skip ?? 0;
    for (; k < w.length; k++) {
      if (w[k] === '--') { k++; break; }
      if (p === 'env' && /^(?:-S|--split-string)/.test(w[k])) return again([w[k].replace(/^(?:-S|--split-string=?)/, ''), ...w.slice(k + 1)].join(' '));
      if (p === 'flock' && w[k] === '-c') return again(w[k + 1] ?? '');
      if (w[k].startsWith('-') && w[k] !== '-') { if (rule.values?.test(w[k])) k++; continue; }
      if (skip-- > 0) continue;
      break;
    }
    if (k >= w.length) return [as(w)]; // only the wrapper itself
    wrapped = p;
    w = w.slice(k);
    if (p === 'xargs' || p === 'parallel') env.via = 'xargs';
  }

  const [first, ...args] = w, prog = base(first), self = as(w);
  const plus = (...texts) => [self, ...texts.filter((t) => typeof t === 'string' && t.trim() && t.length < 1e6).flatMap((t) => again(t))];
  const written = ctx.files.get(file(first));
  if (written !== undefined) return runs(self, written, first, again);

  if (SHELL.test(prog)) {
    const at = args.findIndex((x) => /^-\w*c$/.test(x));
    if (at !== -1) { self.code = args[at + 1] ?? ''; return plus(self.code); }
    const script = args.find((x) => !/^[-+]|^\/dev\/stdin$/.test(x));
    if (script && ctx.files.has(file(script))) return runs(self, ctx.files.get(file(script)), script, again);
    if (!script || args.includes('-s')) { self.stdin = true; return plus(input); }
    return [self];
  }
  if (INTERPRETER.test(prog)) {
    const flag = INLINE[prog.replace(/[\d.]+$|js$/, '')];
    const at = args.findIndex((x) => flag.test(x));
    const script = args.find((x) => !x.startsWith('-'));
    if (at !== -1) self.code = args.slice(at + 1).join('\n');
    else if (!args.length || args[0] === '-') { self.stdin = true; self.code = input; }
    else if (script && ctx.files.has(file(script))) { const t = ctx.files.get(file(script)); if (t.url) self.downloaded = script; else self.code = t; }
    return plus(...started(self.code ?? ''), ...(/^(?:perl|ruby|php)/.test(prog) ? [...(self.code ?? '').matchAll(/`([^`]{1,500})`/g)].map((m) => m[1]) : []));
  }
  switch (prog) {
    case 'cd': case 'pushd': { const to = args.find((a) => !a.startsWith('-')) ?? '~'; ctx.cd = /^[/~$]/.test(to) ? to : `${ctx.cd ? `${ctx.cd}/` : ''}${to}`; return [self]; }
    case 'eval': self.code = args.join(' '); return plus(self.code);
    case 'source': case '.': if (ctx.files.has(file(args[0] ?? ''))) return runs(self, ctx.files.get(file(args[0])), args[0], again); return [self];
    case 'trap': return plus(args[0] === '--' ? args[1] : args[0]);
    case 'alias': return plus(...args.map((a) => a.slice(a.indexOf('=') + 1)));
    case 'su': case 'runuser': case 'script': { const at = args.findIndex((a) => /^(?:-\w*c|--command)$/.test(a)); return at === -1 ? [self] : plus(args[at + 1]); }
    case 'watch': return plus(args.slice(args.findIndex((a, n) => !a.startsWith('-') && !/^(?:-n|--interval)$/.test(args[n - 1] ?? ''))).join(' '));
    case 'ssh': return [self, ...fed(overSsh(args, again), input, again)];
    case 'find': case 'fd': case 'fdfind': return [self, ...foundBy(prog, args, self, again)];
    case 'echo': case 'printf': self.text = echoed(w).slice(0, MAX_TEXT); keep(self, ctx); return [self];
    case 'cat': case 'tee': if (!args.some((a) => !a.startsWith('-')) || prog === 'tee') self.text = input; keep(self, ctx); return [self];
    case 'base64': case 'rev': case 'xxd': self.text = decoded(prog, args, input); keep(self, ctx); return [self];
    case 'curl': case 'wget': downloads(prog, args, self, ctx); return [self];
    case 'awk': case 'gawk': case 'mawk': return plus(...started(args.join('\n')));
    case 'powershell': case 'pwsh': { const at = args.findIndex((a) => /^-c(?:ommand)?$/i.test(a)); self.code = at === -1 ? '' : args.slice(at + 1).join(' '); return plus(self.code); }
    case 'kubectl': case 'oc': { const at = args.indexOf('--'); return at !== -1 && args.includes('exec') ? [self, ...inside(fed(again(quote(args.slice(at + 1))), input, again))] : [self]; }
  }
  const extra = args.flatMap((a, n) => startedByOption(prog, a, args[n + 1] ?? ''));
  for (const e of env) if (/^(?:GIT_SSH_COMMAND|GIT_PAGER|PAGER|GIT_EDITOR|EDITOR|PROMPT_COMMAND)=/.test(e)) extra.push(e.slice(e.indexOf('=') + 1));
  if (extra.length) return plus(...extra);
  if (args[0] === 'compose' && args[1] === 'exec' && prog === 'docker') return [self, ...inside(fed(innerOf(RUNNERS[1], args.slice(1), again), input, again))];
  if (/^(?:npx|bunx|pnpx)$/.test(prog)) return [self, ...again(quote(args.slice(Math.max(0, args.findIndex((a) => !a.startsWith('-'))))))];
  const runner = RUNNERS.find(([tool, verb]) => tool.test(prog) && verb.test(args[0] ?? ''));
  if (runner) { const r = fed(innerOf(runner, args, again), input, again); return [self, ...(runner[3] ? inside(r) : r)]; }
  return [self];
}

/** Turns words back into a line that reads the same. */
const quote = (words) => words.map((x) => `'${x.replaceAll("'", `'\\''`)}'`).join(' ');
/** Marks commands that run in a container, where paths are not this machine's. */
const inside = (cmds) => cmds.map((c) => ({ ...c, elsewhere: true }));

/** Passes standard input on to a program inside, such as `ssh host bash <<EOF`. */
function fed(cmds, input, again) {
  if (input === undefined) return cmds;
  if (!cmds.length) return again(input); // ssh without a command starts a shell
  const last = cmds.at(-1);
  return [...cmds.slice(0, -1), { ...last, input: last.input ?? input }, ...(last.stdin ? again(input) : [])];
}

function innerOf([, , values, skip], args, again) {
  let k = 1;
  for (; k < args.length; k++) {
    if (args[k] === '--') { k++; break; }
    if (args[k].startsWith('-')) { if (values?.test(args[k])) k++; continue; }
    if (skip-- > 0) continue;
    break;
  }
  return again(quote(args.slice(k)));
}

/** A script that this same line wrote or downloaded. */
function runs(self, text, name, again) {
  if (text.url) { self.downloaded = name; return [self]; }
  return [self, ...again(text)];
}

function keep(cmd, ctx) {
  if (cmd.text === undefined) return;
  const to = cmd.redirects.filter((r) => /^&?>/.test(r.op)).map((r) => r.to);
  if (cmd.words[0] === 'tee') to.push(...cmd.words.slice(1).filter((a) => !a.startsWith('-')));
  for (const t of to) if (t) { const old = ctx.files.get(file(t)); ctx.files.set(file(t), `${typeof old === 'string' ? `${old}\n` : ''}${cmd.text}`); }
}

function downloads(prog, args, cmd, ctx) {
  const urls = args.filter((a) => /^https?:/.test(a));
  const at = args.findIndex((a) => (prog === 'curl' ? /^(?:-\w*o|--output)$/ : /^(?:-\w*O|--output-document)$/).test(a));
  const names = [at === -1 ? null : args[at + 1], cmd.redirects.find((r) => r.op.startsWith('>'))?.to];
  if (prog === 'wget' ? at === -1 : args.some((a) => /^(?:-[a-zA-Z]*O|--remote-name)/.test(a))) names.push(...urls.map((u) => base(u.replace(/[?#].*/, ''))));
  for (const n of names) if (n && n !== '-') ctx.files.set(file(n), { url: true });
}

function decoded(prog, args, input) {
  if (input === undefined) return undefined;
  if (prog === 'rev') return input.split('\n').map((l) => [...l].reverse().join('')).join('\n');
  if (!args.some((a) => /^-\w*[dDr]|^--decode/.test(a))) return undefined;
  return Buffer.from(input.replace(/\s/g, ''), prog === 'xxd' ? 'hex' : 'base64').toString().slice(0, MAX_TEXT);
}

function overSsh(args, again) {
  let k = 0;
  const options = [];
  for (; k < args.length && args[k].startsWith('-'); k++) if (/^-[bcDEeFIiJLlmOopQRSWw]$/.test(args[k])) { if (args[k] === '-o') options.push(args[k + 1] ?? ''); k++; } else options.push(args[k].slice(2));
  const proxy = options.map((o) => /^(?:Proxy|Local)Command[= ](.*)/i.exec(o)?.[1]).filter(Boolean);
  return [...proxy.flatMap((p) => again(p)), ...again(args.slice(k + 1).join(' '))];
}

/** Programs that find starts, and `find -delete` as an rm. */
function foundBy(prog, args, self, again) {
  const at = args.findIndex((a) => (prog === 'find' ? /^-(?:exec|execdir|ok|okdir)$/ : /^(?:-[xX]|--exec|--exec-batch)$/).test(a));
  const paths = [];
  if (prog === 'find') for (const a of args) { if (/^-[HLP]$/.test(a)) continue; if (/^[-(!]/.test(a)) break; paths.push(a); }
  const tests = at === -1 ? args : args.slice(0, at);
  self.search = { paths: paths.length ? paths : ['.'], filtered: prog !== 'find' || tests.some((a) => /^-[a-z]/i.test(a) && !/^-(?:type|print0?|delete|(?:min|max)?depth|xdev|mount|follow|[HLP]|warn|nowarn|ls)$/.test(a)) };
  if (args.includes('-delete')) return [{ ...self, words: ['rm', '-r', '{}'], path: 'rm', found: self.search }];
  if (at === -1) return [];
  const end = args.findIndex((a, n) => n > at && (a === ';' || a === '+'));
  return again(quote(args.slice(at + 1, end === -1 ? undefined : end))).map((c) => ({ ...c, found: self.search }));
}

/** Commands started from code: os.system("..."), execSync("..."), subprocess.run(["rm", "-rf", "/"]). */
function started(code) {
  const out = [];
  const call = /\b(?:system|popen|exec(?:Sync|File|FileSync)?|spawn(?:Sync)?|getoutput|check_output|check_call|call|run|Popen|passthru|shell_exec|backtick|shell script)\s{0,5}\(?\s{0,5}(\[?)\s{0,5}[frb]?(["'`])/g;
  for (let m; out.length < 50 && (m = call.exec(code));) {
    const from = call.lastIndex, end = close(code, m[2], from);
    const first = code.slice(from, end).replace(/\\(["'`\\])/g, '$1');
    if (!m[1] && !/^\s*,\s*\[/.test(code.slice(end + 1, end + 10))) { out.push(first); continue; }
    const list = code.slice(end + 1, end + 2000).split(']')[0].match(/"[^"]*"|'[^']*'/g) ?? [];
    out.push(quote([first, ...list.map((x) => x.slice(1, -1))]));
  }
  for (const m of code.matchAll(/%x[({[]([^\n)}\]]{1,500})/g)) out.push(m[1]);
  return out;
}
function close(code, mark, from) {
  for (let k = from; k < code.length; k++) { if (code[k] === '\\') k++; else if (code[k] === mark) return k; }
  return code.length;
}

/** Options that name a program to start. */
function startedByOption(prog, a, next) {
  if (prog === 'tar') {
    const m = /^--(?:checkpoint-action=exec|to-command|use-compress-program)=(.*)/s.exec(a);
    return m ? [m[1]] : a === '-I' ? [next] : [];
  }
  if (prog === 'git') {
    const m = /^(?:core\.(?:sshcommand|pager|editor|fsmonitor)|diff\.external|sequence\.editor|credential\.helper)=(.*)/is.exec(a);
    if (m) return [m[1].replace(/^!/, '')];
    const alias = /^alias\.[\w-]+=!(.*)/s.exec(a);
    return alias ? [alias[1]] : /^alias\./.test(a) && next.startsWith('!') ? [next.slice(1)] : [];
  }
  if (prog === 'rsync' && /^(?:-e|--rsh)$/.test(a)) return [next];
  return [];
}
