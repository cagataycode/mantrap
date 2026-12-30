// Fixed rules for one Python package. The levels are the same as in package-rules.js.
import { posix } from 'node:path';
import { CREDENTIAL_PATHS, EXFIL_HOST, HIDDEN_TEXT, findInjection } from '../shared/text.js';
import { collector, nearby, programFor, readText } from './findings.js';
import { lookalikePython } from './lookalike.js';
import { obfuscated } from './package-rules.js';
import { AGENT_ABUSE, CLOUD_META, EXFIL_INBOX, MAX_FILE } from './patterns.js';
import * as P from './python-patterns.js';

const PYTHON = /\.pyw?$/i;
const SMALL = 40_000; // in a larger file, two signs only count together when they are close
const SOCKET = /\bsocket\b|\/dev\/tcp|\bnc/;
const CLOSE = 3000;
const TINY = 10_000; // the rest of such a file can't explain a suspicious part

// Parts worth showing to Jev.
const HINTS = [P.SENDS, P.PROCESS, P.RUNS_TEXT, P.UNPACKS, P.LOOT, P.ENV_DUMP];

/** What the package says about itself. */
function about(files) {
  const meta = [...files].find(([f]) => /(?:^|\/)(?:PKG-INFO|METADATA)$/.test(f))?.[1].toString('utf8') ?? '';
  return { description: /^Summary: (.*)$/m.exec(meta)?.[1], dependencies: Object.fromEntries([...meta.matchAll(/^Requires-Dist: ([\w.-]+)/gm)].map(([, n]) => [n, ''])) };
}

/** Files that run while the package is installed, or each time Python starts, with the smaller local files they import. */
export function runsEarly(files) {
  const reached = new Set(), queue = [];
  const add = (path, most = Infinity) => { if (files.get(path)?.length < most && !reached.has(path)) { reached.add(path); queue.push(path); } };
  for (const f of files.keys()) if (/^(?:wheel\/)?(?:setup\.py|[^/]+\.pth|(?:.+\/)?(?:site|user)customize\.py)$/.test(f)) add(f);
  const backend = /^\s*backend-path\s*=\s*\[([^\]]{0,300})\]/m.exec(files.get('pyproject.toml')?.toString('utf8') ?? '')?.[1];
  if (backend) for (const [, dir] of backend.matchAll(/['"]([^'"]+)['"]/g)) for (const f of files.keys()) if (PYTHON.test(f) && posix.dirname(f) === posix.normalize(dir)) add(f);
  while (queue.length && reached.size < 40) {
    const from = queue.shift(), dir = posix.dirname(from), text = readText(files.get(from).subarray(0, MAX_FILE));
    for (const [, a, b] of text.matchAll(/^[ \t]*(?:from\s+\.*([\w.]+)\s+import|import\s+([\w.]+))/gm)) {
      const path = posix.join(dir, (a ?? b).replaceAll('.', '/'));
      // Setup scripts often import the package itself for its version number, so its large files don't count as install code.
      add(`${path}.py`, SMALL); add(`${path}/__init__.py`, SMALL);
    }
  }
  return reached;
}

/** The kinds of machine details that code asks for. */
const machineDetails = (text) => new Set((text.match(P.MACHINE) ?? []).map((s) => s.replace(/[\s('"]+/g, '')));

/** Rules for one file. `early` means that it runs on install, `quiet` that it is a test or an example. */
function inspectFile(add, file, text, { early, quiet }) {
  const at = (re) => text.search(re), has = (re) => re.test(text);
  const level = (onInstall, other) => (early ? onInstall : quiet ? 'info' : other);
  const small = text.length < SMALL;
  const flag = (re, id, onInstall, other, message) => { const i = at(re); if (i !== -1) add(level(onInstall, other), id, message, file, text, i); return i !== -1; };
  if (early) text = text.replace(/^[ \t]*#.*$/gm, ''); // notes in a setup script often show commands
  const sends = has(P.SENDS), starts = has(P.PROCESS);
  /** Flags `a` when it stands close to `b`. In a small file, anywhere will do. */
  const pair = (a, b, id, onInstall, other, message, distance = CLOSE) => { const i = nearby(text, a, b, small ? Infinity : distance); if (i !== -1) add(level(onInstall, other), id, message, file, text, i); return i !== -1; };

  // Hidden code.
  // Tables of fonts, pictures and messages look unreadable too, but they don't run text as code.
  const unreadable = has(P.RUNS_ANYTHING) && obfuscated(text);
  if (unreadable) add(level('block', 'high'), 'obfuscated', `code is deliberately unreadable: ${unreadable}`, file);
  else if (has(P.RUNS_ANYTHING) && (text.match(P.OWN_NAMES)?.length ?? 0) > 30) add(level('block', 'high'), 'obfuscated', 'code is deliberately unreadable: names made of look-alike letters', file);
  const invisible = at(HIDDEN_TEXT);
  if (invisible !== -1) add(level('high', 'info'), 'hidden-text', 'contains invisible or direction-changing characters', file, text, invisible);
  flag(P.DECODE_RUN, 'decode-and-run', 'block', 'high', 'decodes hidden text and runs it as code')
    || pair(P.RUNS_TEXT, P.UNPACKS, 'decode-and-eval', 'block', 'high', 'decodes text and runs code from text', 500);
  flag(P.HIDDEN_WORDS, 'hidden-names', 'block', 'high', 'hides the names of the functions it calls');
  for (const [id, re, message] of P.TRICKS) flag(re, id, 'block', 'high', message);
  flag(P.PACKERS, 'packer', 'high', 'high', 'its code is packed, so nobody can read what it does');

  // Code from somewhere else.
  flag(P.FETCH_RUN, 'remote-code', 'block', 'high', 'downloads text and runs it as code');
  flag(P.HIDDEN_SHELL, 'hidden-shell', 'block', 'high', 'starts a hidden Windows command');
  flag(P.PIPE_SHELL, 'pipe-shell', 'block', 'info', 'downloads a script and runs it straight away');
  if (starts && (early || small)) {
    if (sends && has(P.PROGRAM_FILE) && (early || text.length < TINY)) add(level('block', 'high'), 'program-download', 'downloads a Windows program and can start programs', file, text, at(P.PROGRAM_FILE));
    else if (has(P.PROGRAM_URL)) add(level('block', 'medium'), 'program-download', 'links to a program and can start programs', file, text, at(P.PROGRAM_URL));
  }

  // Theft and spying.
  const drop = at(EXFIL_HOST);
  if (drop !== -1) add(level('block', has(EXFIL_INBOX) || has(P.TEST_SERVER) ? 'high' : 'medium'), 'drop-address', 'sends to an address often used to collect stolen data', file, text, drop);
  pair(P.LOOT, P.SENDS, 'browser-data', 'block', small ? 'high' : 'medium', 'reads stored passwords, chat accounts or wallets, and uses the network')
    || flag(P.LOOT, 'browser-data', 'high', 'medium', 'reads stored passwords, chat accounts or wallets');
  pair(CREDENTIAL_PATHS, P.SENDS, 'credentials-network', 'block', 'medium', 'reads files that hold sign-in details and uses the network');
  pair(P.ENV_DUMP, P.SENDS, 'env-network', 'block', small && !starts ? 'medium' : 'info', 'collects every environment variable and uses the network');
  const details = machineDetails(text);
  const tiny = text.length < TINY;
  if (sends && (details.size >= 2 || (early && details.size))) add(level('high', tiny && starts ? 'high' : small && details.size >= 3 ? 'medium' : 'info'), 'machine-report', `reads machine details (${[...details].slice(0, 4).join(', ')}) and uses the network`, file, text, text.search(new RegExp(P.MACHINE.source)));
  pair(P.KEYLOG, P.SENDS, 'keylogger', 'block', 'high', 'can record what is typed, and uses the network');
  pair(P.SCREEN, P.SENDS, 'screen', 'high', 'medium', 'can take pictures of the screen, and uses the network');
  pair(P.CLIP_SWAP, P.WALLET_SHAPE, 'wallet-swap', 'block', 'high', 'looks for wallet addresses in the clipboard');

  // Control of the machine.
  pair(P.REVERSE_SHELL, SOCKET, 'reverse-shell', 'block', 'high', 'can hand control of the machine to a remote server');
  flag(P.RUN_REPLY, 'remote-command', 'block', 'high', 'runs what a server sends back as a command');
  flag(P.PERSIST, 'persistence', 'high', small && (sends || starts) ? 'medium' : 'info', 'can make itself start again after a restart');
  flag(CLOUD_META, 'cloud-credentials', 'high', 'info', 'contacts the address that hands out cloud credentials');
  flag(AGENT_ABUSE, 'agent-abuse', 'block', 'medium', 'runs an AI coding agent with its safety prompts turned off');
  if (sends && small) flag(P.RAW_IP, 'raw-ip', 'high', 'medium', 'contacts a server by number instead of name');
  if (starts && small) flag(P.BACKGROUND, 'background', 'high', 'medium', 'starts a program that runs out of sight');

  if (!early) return;
  const own = has(P.OWN_INSTALL);
  if (sends) add(own || (tiny && starts) ? 'high' : 'medium', 'install-net', own ? 'has its own install step and uses the network' : 'install code uses the network', file, text, at(P.SENDS));
  if (starts && has(P.UNPACKS)) add('high', 'install-hidden', 'install code decodes text and starts other programs', file, text, at(P.UNPACKS));
  if (/['"][A-Za-z0-9+/]{3000,}={0,2}['"]/.test(text)) add('high', 'install-payload', 'install code carries a large encoded payload', file, text, at(/['"][A-Za-z0-9+/]{3000,}/));
  if (has(P.NUMBER_LIST)) add('high', 'install-numbers', 'install code carries a long list of numbers, which can hide code', file, text, at(P.NUMBER_LIST));
  if (/\.pth$/.test(file) && /^\s*import\b/m.test(text) && /\b(?:exec|eval|subprocess|socket|urllib|requests|base64|os\.system)\b/.test(text)) add(/\b(?:eval|subprocess|socket|urllib|requests|base64|os\.system)\b|\bexec\(\s*(?:compile\(\s*)?open\(/.test(text) ? 'high' : 'medium', 'start-file', 'runs code each time Python starts', file, text, 0);
  flag(P.PIP_ELSEWHERE, 'install-elsewhere', 'high', 'high', 'install code installs packages from another address');
  if (/\.py$/.test(file)) flag(P.PIP_IN_CODE, 'install-more', 'medium', 'info', 'install code installs other packages by itself');
}

export function inspectPython({ name }, { files, links }) {
  const { findings, add } = collector();
  if (links.length) add('info', 'links', `contains links to other files: ${links.slice(0, 3).join(', ')}`);
  const twin = lookalikePython(name);
  if (twin) add('medium', 'lookalike', `the name is one character away from the popular package "${twin}"`);
  const early = runsEarly(files);
  let scanned = 0;
  for (const [file, data] of files) {
    const system = programFor(data);
    if (system) { add(/\.(?:so|pyd|dylib|dll)(?:\.|$)/i.test(file) || !/\.exe$/i.test(file) ? 'info' : 'medium', 'binary', `contains a ready-made ${system} program`, file); continue; }
    if (/(?:^|\/)(?:readme|agents|claude|skill)[^/]*\.md$/i.test(file)) {
      const text = data.subarray(0, 512 * 1024).toString('utf8');
      for (const hit of findInjection(text)) add('medium', 'agent-instructions', `text aimed at AI agents: ${hit.why}`, file, text, text.indexOf(hit.excerpt.slice(0, 10)));
    }
    if (!PYTHON.test(file) && !early.has(file)) continue;
    if (data.length > MAX_FILE) { add('medium', 'too-large', 'code file is too large to scan', file); continue; }
    scanned++;
    inspectFile(add, file, readText(data), { early: early.has(file), quiet: P.TEST_FILE.test(file) && !early.has(file) });
  }
  if (!scanned) add('info', 'no-code', 'contains no Python code that this scanner reads');
  return { findings, manifest: about(files), scripts: {}, reached: [...early], hints: HINTS };
}
