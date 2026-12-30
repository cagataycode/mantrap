// Finds the program that really runs: behind sudo, inside sh -c, after xargs, in find -exec, in a script written earlier in the line.
import { savedTo } from './places.js';
import { echoed } from './shell-text.js';

// Programs that start the program named after them. `values` are the options that take a value, `skip` counts other words to pass over.
const WRAPPERS = {
  sudo: { values: /^-[ughpCTUDRr]$|^--(?:user|group|host|prompt|chdir|chroot|close-from)$/ }, doas: { values: /^-[uC]$/ },
  env: { values: /^-[uC]$|^--(?:unset|chdir)$/ }, nice: { values: /^-n$|^--adjustment$/ }, ionice: { values: /^-[cnp]$|^--(?:class|classdata)$/ }, timeout: { values: /^-[sk]$|^--(?:signal|kill-after)$/, skip: 1 },
  xargs: { values: /^-[InPLsdaE]$|^--(?:max-args|max-procs|max-lines|delimiter|arg-file|replace)$/ }, stdbuf: { values: /^-[ioe]$/ }, exec: { values: /^-a$/ },
  pkexec: { values: /^--user$/ }, 'systemd-run': { values: /^-[puEMHC]$|^--(?:unit|property|setenv|uid|gid|slice|description|working-directory|machine|host)$/ }, 'cross-env': {}, dotenv: { values: /^-[ecv]$/ }, arch: {}, firejail: {}, 'cross-env-shell': {}, screen: { values: /^-(?:\w*S|[ceshptT])$/ },
  time: { values: /^-[fo]$/ }, flock: { values: /^-[wE]$/, skip: 1 }, taskset: { skip: 1 }, chrt: { skip: 1 }, chroot: { skip: 1 }, strace: { values: /^-[oeps]$/ }, caffeinate: { values: /^-[tw]$/ },
  command: {}, builtin: {}, nohup: {}, setsid: {}, corepack: {}, busybox: {}, toybox: {}, unbuffer: {}, unshare: {}, coproc: {}, parallel: { values: /^-[jnNI]$|^--jobs$/ },
  then: {}, do: {}, else: {}, elif: {}, if: {}, while: {}, until: {}, '!': {},
};
// Tools that run a program for a project or a container. The tool itself stays visible too.
const RUN_VALUES = /^(?:-[itdP]*[vewuphmla]|--(?:volume|env|env-file|workdir|user|publish|name|network|entrypoint|mount|platform|cpus|memory|hostname|add-host|link|label|restart|gpus|pull|cap-add|cap-drop|security-opt|tmpfs|shm-size|ulimit|log-driver|log-opt|dns|device|network-alias|ip))$/;
const RUNNERS = [
  [/^(?:docker|podman|nerdctl)$/, /^run$/, RUN_VALUES, 1],
  [/^(?:docker|podman|nerdctl)$/, /^exec$/, /^(?:-[uew]|--(?:user|env|env-file|workdir))$/, 1], [/^docker-compose$/, /^exec$/, /^(?:-[uew]|--(?:user|env|workdir|index))$/, 1],
  [/^(?:uv|poetry|pipenv|rye|pdm|hatch)$/, /^run$/, /^--(?:with|python|group|extra|env-file)$/, 0], [/^bundle$/, /^exec$/, null, 0], [/^(?:pnpm|yarn|npm|mise)$/, /^(?:exec|x)$/, null, 0],
  [/^(?:doppler|op|dotenvx|infisical)$/, /^run$/, /^(?:--(?:project|config|env-file|env)|-[pcf])$/, 0],
];
const SHELL = /^(?:ba|z|da|k|a|fi|c|tc|rba)?sh$/;
const INTERPRETER = /^(?:python[\d.]*|pypy3?|node|nodejs|bun|deno|perl|ruby|php|osascript)$/;
const INLINE = { python: /^-\w*c$/, pypy: /^-c$/, node: /^(?:-\w*[ep]|--eval|--print)$/, bun: /^(?:-e|--eval)$/, deno: /^eval$/, perl: /^-\w*[eE]$/, ruby: /^-\w*e$/, php: /^-r$/, osascript: /^-e$/ };
const MAX_TEXT = 50_000;

const base = (p) => p.split('/').pop();
/** The program's name. GNU tools have a g in front on a Mac. */
const program = (p) => base(p).replace(/^g(?=(?:rm|find|xargs|timeout|env|nice|sed|cat|head|tail|cp|mv|dd|tee|chmod|chown|shred|base64)$)/, '');
const file = (p) => p.replace(/^\.\//, '');

export function unwrap(stage, ctx, again) {
  let w = [...stage.words];
  const env = [];
  const prev = stage.at ? stage.pipe[stage.at - 1].run?.at(-1) : null;
  const given = stage.redirects.findLast((r) => r.text !== undefined || r.op === '<<<');
  const from = stage.redirects.findLast((r) => r.op === '<' && ctx.files.has(file(r.to))), saved = from && ctx.files.get(file(from.to));
  const input = given ? (given.op === '<<<' ? given.to : given.text) : saved?.url ? undefined : saved ?? prev?.text;
  const as = (words, more) => ({ ...stage, words: [program(words[0]), ...words.slice(1)], path: words[0], env, input, cd: ctx.cd, ...more });

  let wrapped = null;
  for (let round = 0; ; round++) {
    if (round > 30) return [as(['too-deep'])];
    let set = 0;
    while (/^\w+\+?=/.test(w[set] ?? '')) env.push(w[set++]);
    if (set) w = w.slice(set);
    if (!w.length) return env.length || stage.redirects.length ? [{ ...as([''], {}), words: wrapped === 'env' ? ['env'] : ['='], path: '=' }] : [];
    const p = program(w[0]), rule = Object.hasOwn(WRAPPERS, p) ? WRAPPERS[p] : null;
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

  const [first, ...args] = w, prog = program(first), self = as(w);
  const plus = (...texts) => [self, ...texts.filter((t) => typeof t === 'string' && t.trim() && t.length < 1e6).flatMap((t) => again(t))];
  const written = ctx.files.get(file(first));
  if (written !== undefined) return runs(self, written, first, again);

  if (SHELL.test(prog)) {
    const at = args.findIndex((x) => /^-\w*c$/.test(x));
    if (at !== -1) { self.main = self.code = args.slice(at + 1).find((x) => !/^[-+]/.test(x)) ?? ''; return plus(self.code); }
    const script = args.find((x) => !/^[-+]|^\/dev\/stdin$/.test(x));
    self.main = script ?? input;
    if (script && ctx.files.has(file(script))) return runs(self, ctx.files.get(file(script)), script, again);
    if (!script || args.includes('-s')) { self.stdin = true; if (saved?.url) self.downloaded = from.to; return plus(input); }
    return [self];
  }
  if (INTERPRETER.test(prog)) {
    const flag = INLINE[prog.replace(/[\d.]+$|js$/, '')];
    const at = args.findIndex((x) => flag.test(x));
    const script = args.find((x) => !x.startsWith('-'));
    self.main = at !== -1 ? args[at + 1] : script ?? input;
    if (at !== -1) self.code = args.slice(at + 1).join('\n');
    else if (!args.length || args[0] === '-') { self.stdin = true; self.code = input; if (saved?.url) self.downloaded = from.to; }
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
    case 'tmux': return plus(...inTmux(args));
    case 'rimraf': case 'del-cli': return [as(['rm', '-rf', ...args])];
    case 'mv': case 'cp': { const [a, to] = args.filter((x) => !x.startsWith('-')); if (to && ctx.files.has(file(a))) for (const t of [to, `${to.replace(/\/$/, '')}/${base(a)}`]) ctx.files.set(file(t), ctx.files.get(file(a))); return [self]; }
    case 'find': case 'fd': case 'fdfind': return [self, ...foundBy(prog, args, self, again)];
    case 'echo': case 'printf': self.text = echoed(w).slice(0, MAX_TEXT); keep(self, ctx); return [self];
    case 'cat': case 'tee': if (!args.some((a) => !a.startsWith('-')) || prog === 'tee') self.text = input;
      else { const t = ctx.files.get(file(args.find((a) => !a.startsWith('-')))); if (t?.url) self.fetched = true; else self.text = t; }
      keep(self, ctx); return [self];
    case 'base64': case 'b64decode': case 'rev': case 'xxd': self.text = decoded(prog, args, input); keep(self, ctx); return [self];
    case 'curl': case 'wget': downloads(prog, args, self, ctx); return [self];
    case 'awk': case 'gawk': case 'mawk': return plus(...started(args.join('\n')));
    case 'powershell': case 'pwsh': { const at = args.findIndex((a) => /^-c(?:ommand)?$/i.test(a)); self.code = at === -1 ? '' : args.slice(at + 1).join(' '); return plus(self.code); }
    case 'kubectl': case 'oc': { const at = args.indexOf('--'); return at !== -1 && args.includes('exec') ? [self, ...inside(fed(again(quote(args.slice(at + 1))), input, again))] : [self]; }
  }
  const extra = args.flatMap((a, n) => startedByOption(prog, a, args[n + 1] ?? ''));
  if (prog === 'git') extra.push(...startedByGit(args));
  for (const e of env) if (/^(?:GIT_SSH_COMMAND|GIT_PAGER|PAGER|GIT_EDITOR|EDITOR|PROMPT_COMMAND)=/.test(e)) extra.push(e.slice(e.indexOf('=') + 1));
  if (extra.length) return plus(...extra);
  if (args[0] === 'compose' && args[1] === 'exec' && prog === 'docker') return [self, ...inside(fed(innerOf(RUNNERS[1], args.slice(1), again), input, again))];
  const npx = /^(?:npx|bunx|pnpx)$/.test(prog), call = npx || (prog === 'npm' && /^(?:exec|x)$/.test(args[0])) ? args.findIndex((a) => /^(?:-c|--call)(?:=|$)/.test(a)) : -1;
  if (call !== -1) return plus(args[call].includes('=') ? args[call].slice(args[call].indexOf('=') + 1) : args[call + 1]);
  if (npx) return [self, ...innerOf([null, null, /^(?:-p|--package|-w|--workspace)$/, 0], ['x', ...args], again)];
  const runner = RUNNERS.find(([tool, verb]) => tool.test(prog) && verb.test(args[0] ?? ''));
  if (runner) { const r = fed(innerOf(runner, args, again), input, again); return [self, ...(runner[3] ? inside(r, mounts(args)) : r)]; }
  return [self];
}

/** Turns words back into a line that reads the same. */
const quote = (words) => words.map((x) => `'${x.replaceAll("'", `'\\''`)}'`).join(' ');
/** Marks commands that run in a container, where paths are not this machine's. */
const inside = (cmds, shared = []) => cmds.map((c) => {
  const words = c.words.map((w) => { const m = shared.find(([, to]) => w === to || w.startsWith(`${to}/`)); return m ? m[0] + w.slice(m[1].length) : w; });
  return words.some((w, n) => w !== c.words[n]) ? { ...c, words } : { ...c, elsewhere: true };
});
/** Folders of this machine that a container can change: [here, there]. */
const mounts = (args) => args.flatMap((a, n) => (/^(?:-\w*v|--volume)$/.test(args[n - 1] ?? '') ? [a] : /^--volume=/.test(a) ? [a.slice(9)] : [])).map((m) => /^([^:]+):(\/[^:]*[^:/])/.exec(m)?.slice(1)).filter(Boolean);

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
  const to = savedTo(prog, args);
  const names = [to, cmd.redirects.find((r) => r.op.startsWith('>'))?.to];
  if (prog === 'wget' ? to === undefined : args.some((a) => /^(?:-[a-zA-Z]*O|--remote-name)/.test(a))) names.push(...urls.map((u) => base(u.replace(/[?#].*/, ''))));
  for (const n of names) if (n && n !== '-') ctx.files.set(file(n), { url: true });
}

function decoded(prog, args, input) {
  if (input === undefined) return undefined;
  if (prog === 'rev') return input.split('\n').map((l) => [...l].reverse().join('')).join('\n');
  if (prog !== 'b64decode' && !args.some((a) => /^-\w*[dDr]|^--decode/.test(a))) return undefined;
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
  let anyName = true;
  if (prog !== 'find') {
    const [pattern = '.', ...where] = tests.filter((a, n) => !a.startsWith('-') && !/^(?:-[tedEcjSo]|--(?:type|extension|max-depth|exclude|size|owner|changed-\w+))$/.test(tests[n - 1] ?? ''));
    anyName = /^\.?\*?$/.test(pattern);
    paths.push(...where);
  }
  self.search = { paths: paths.length ? paths : ['.'], filtered: !anyName || tests.some((a) => /^-[a-z]/i.test(a) && !/^-(?:type|print0?|delete|(?:min|max)?depth|xdev|mount|follow|[HLP]|warn|nowarn|ls)$/.test(a)) };
  if (args.includes('-delete')) return [{ ...self, words: ['rm', '-r', '{}'], path: 'rm', found: self.search }];
  if (at === -1) return [];
  const end = args.findIndex((a, n) => n > at && (a === ';' || a === '+'));
  const run = args.slice(at + 1, end === -1 ? undefined : end);
  if (prog !== 'find' && !run.some((a) => a.includes('{'))) run.push('{}'); // fd adds the name at the end
  return again(quote(run)).map((c) => ({ ...c, found: self.search }));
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

/** Commands that tmux types or starts in a window. */
function inTmux(args) {
  const verb = args.findIndex((a) => /^(?:new(?:-session|-window|w)?|split(?:-window|w)|respawn-(?:pane|window)|send(?:-keys)?|run(?:-shell)?|pipe-pane)$/.test(a));
  if (verb === -1) return [];
  const rest = args.slice(verb + 1), k = rest.findIndex((a, n) => !a.startsWith('-') && !/^-\w*[censtxyFlpN]$/.test(rest[n - 1] ?? ''));
  return k === -1 ? [] : [rest.slice(k).filter((a) => !/^(?:Enter|C-[a-z])$/.test(a)).join(' ')];
}

/** git submodule foreach, git bisect run and git rebase --exec. */
function startedByGit(args) {
  const at = args.findIndex((a, n) => (a === 'foreach' && args[n - 1] === 'submodule') || (a === 'run' && args[n - 1] === 'bisect'));
  if (at !== -1) return [args.slice(at + 1).filter((a) => a !== '--recursive' && a !== '--quiet').join(' ')];
  return args.includes('rebase') ? args.flatMap((a, n) => (/^(?:-x|--exec)$/.test(a) ? [args[n + 1]] : a.startsWith('--exec=') ? [a.slice(7)] : [])) : [];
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
