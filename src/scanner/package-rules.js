// Fixed rules for one package. Each finding has a level:
//   block   strong evidence of malware on its own
//   high    needs a person to look
//   medium  needs a look when two different ones appear together
//   info    recorded only
import { posix } from 'node:path';
import { CREDENTIAL_PATHS, EXFIL_HOST, HIDDEN_TEXT, around, findInjection, redact, visible } from '../shared/text.js';
import { lookalike } from './lookalike.js';
import {
  CODE, MAX_FILE, NETWORK, PROCESS, ENV_ALL, ENV_DUMP, HOST_INFO, RAW_IP, EXFIL_INBOX, SECRETS_WORKFLOW, SPREAD_LOOP, CLOUD_META, DECODE_RUN, PIPE_SHELL, RUN_TEXT, FETCHING, SHELL_SEND, PERSIST, REVERSE_SHELL, AGENT_ABUSE, SELF_SPREAD, REPO_TAKEOVER, CRYPTO_SWAP, CLIPBOARD, TEST_FILE, OS_MODULE, OS_CALL, EVAL_CALL,
  PUBLISH_CALL, WRITE_MANIFEST, GLOBAL_REQUIRE, PACKED, DECODES, EVALS, HIDDEN_EVALS, WASM, SYSTEM_USERS, SENDS, HIDDEN_NAMES, PROGRAM_URL, STARTS,
  LOGIN_FILES, RUN_REPLY, NO_CERT_CHECK, SHELL_TEXT,
} from './patterns.js';

function obfuscated(text) {
  const hexNames = text.match(/\b_0x[a-f0-9]{4,}\b/g)?.length ?? 0;
  if (hexNames > 30) return 'names like _0x3fa2 throughout, as left by an obfuscator';
  const escapes = text.match(/\\x[0-9a-f]{2}/gi)?.length ?? 0;
  if (escapes > 400 && escapes * 4 > text.length * 0.2) return 'most of the text is written as character codes';
  if (/\bvar\s+_\$_[a-f0-9]{4}\b|global\[['"]!['"]\]\s*=|\['fromCharCode'\]\s*\(\s*127\s*\)/.test(text)) return 'matches a known malware obfuscator';
  // The start-up loop that the most common JavaScript obfuscator leaves behind, whatever names it uses.
  if (/while\s*\(\s*!!\s*\[\]\s*\)/.test(text) && /\[?['"]?push['"]?\]?\s*\(\s*\w[\w$\u0080-\uFFFF]*\s*(?:\[['"]shift['"]\]|\.shift)\s*\(\)/u.test(text)) return 'it has the start-up loop of a common obfuscator';
  if (/\beval\s*\(\s*(?:\(\s*)?function\b[\s\S]{0,400}fromCharCode/.test(text)) return 'it rebuilds its real code from numbers or shifted letters';
  for (const m of text.matchAll(/(?:\b\d{1,3}\s*,\s*)+/g)) {
    if (m[0].length > 2000 && m[0].match(/\d{2,3}/g)?.length >= 800 && /\b(?:eval|Function)\s*\(/.test(text.slice(Math.max(0, m.index - 600), m.index))) return 'it holds a long list of numbers that it turns into text';
  }
  if (PACKED.test(text)) return 'its real code is packed into one string and unpacked by eval';
  if (/(?:\\u00[4-7][0-9a-f]){6}/i.test(text) && text.length < 20_000) return 'plain words are written as character codes';
  if (/(?:\b\w{1,3}\(\d{2,3}\)\s*\+\s*){20}/.test(text) || /\bexec(?:Sync)?\s*\(\s*Buffer\.from\s*\(\s*\[\s*\d/.test(text)) return 'words are spelled out as numbers';
  // Code pushed far off the right edge of the screen.
  if (/\S[ \t]{200,}[^\s/*][^\n]{80,}/.test(text)) return 'code is pushed far off the side of the screen';
  return null;
}

/** File text. Browsers also run JavaScript saved as UTF-16, which would slip past every pattern if read as UTF-8. */
function readText(b) {
  if (b[0] === 0xff && b[1] === 0xfe) return b.subarray(2).toString('utf16le');
  if (b.length > 40 && b[1] === 0 && b[3] === 0 && b[5] === 0 && b[7] === 0 && b[0] && b[2]) return b.toString('utf16le');
  return b.toString('utf8');
}

/** Shell commands, module names or addresses that only show once the text is put back together. */
function hiddenWords(text) {
  const words = /child_process|rundll32|https?:\/\/|powershell/gi;
  const joined = text.replace(/(['"])\s*\+\s*\1/g, '');
  if (joined.length < text.length) {
    const before = new Set((text.match(words) ?? []).map((w) => w.toLowerCase()));
    const found = (joined.match(words) ?? []).find((w) => !before.has(w.toLowerCase()));
    if (found) return text.search(/(['"])\s*\+\s*\1/);
  }
  let n = 0;
  for (const m of text.matchAll(/['"`]([A-Za-z0-9+/]{40,}={0,2})['"`]/g)) {
    if (++n > 50) break;
    const plain = Buffer.from(m[1].slice(0, 4000), 'base64').toString('latin1');
    if (SHELL_TEXT.test(plain) && !/[^\t\r\n\x20-\x7e]/.test(plain.slice(0, 200))) return m.index;
  }
  return -1;
}

/** Details of the machine that the code asks for, however it loads the os module. */
function machineDetails(text) {
  const found = new Set((text.match(HOST_INFO) ?? []).map((s) => s.replace(/^require\(.*?\)/, 'os').replace(/\s*\($/, '')));
  const modules = new Set();
  for (const [, names, whole] of text.matchAll(OS_MODULE)) {
    if (whole) modules.add(whole);
    for (const [n] of names?.matchAll(/\b(?:hostname|userInfo|networkInterfaces|homedir)\b(?=\s*(?:[,:=]|as\b|$))/g) ?? []) found.add(`os.${n}`);
  }
  if (modules.size) for (const [, whole, n] of text.matchAll(OS_CALL)) if (modules.has(whole)) found.add(`os.${n}`);
  return found;
}

/** Where a collection address stands, or -1. A bare name in a list of names, as in a list of public domains, is not one. */
function dropAddress(text, inInstall) {
  if (inInstall) return text.search(EXFIL_HOST);
  for (const m of text.matchAll(new RegExp(EXFIL_HOST.source, 'gi'))) {
    const end = m.index + m[0].length;
    if (!/['"]\s*,\s*['"](?:\w{1,3}\.)?$/.test(text.slice(Math.max(0, m.index - 20), m.index)) || !/^['"]\s*,\s*['"]/.test(text.slice(end, end + 20))) return m.index;
  }
  return -1;
}

const magic = (b) => {
  if (b.length < 4) return null;
  const m = b.readUInt32BE(0);
  if (m === 0x7f454c46) return 'Linux';
  if ([0xcffaedfe, 0xcefaedfe, 0xfeedfacf].includes(m) || (m === 0xcafebabe && b.length > 4096)) return 'macOS';
  if (b[0] === 0x4d && b[1] === 0x5a && b.length > 1024) return 'Windows';
  return null;
};

/** Files an install script would run, following relative imports. */
function installFiles(scripts, files) {
  const reached = new Set();
  const queue = [];
  const add = (path) => {
    path = path.replace(/\/$/, '');
    for (const p of [path, `${path}.js`, `${path}.cjs`, `${path}.mjs`, `${path}/index.js`]) {
      if (files.has(p) && !reached.has(p)) { reached.add(p); queue.push(p); return; }
    }
  };
  for (const cmd of scripts) {
    for (const word of cmd.split(/[\s;&|"'()]+/)) if (word && !word.startsWith('-')) add(posix.normalize(word));
  }
  while (queue.length && reached.size < 60) {
    const from = queue.shift();
    const text = files.get(from).subarray(0, MAX_FILE).toString('utf8');
    for (const m of text.matchAll(/(?:require\(|from|import\(?|join\(\s*__dirname\s*,|resolve\(\s*__dirname\s*,)\s*['"`]([^'"`\n]+)['"`]/g)) {
      if (m[1].startsWith('.') || m[0].includes('__dirname')) add(posix.normalize(posix.join(posix.dirname(from), m[1])));
    }
    // Files it starts as separate programs: exec('node other.js'), fork('other.js'). Those paths start at the package folder.
    for (const m of text.matchAll(/\b(?:exec|execSync|spawn|spawnSync|fork)\s*\(\s*['"`](?:node\s+)?([\w./-]+\.[cm]?js)\b/g)) add(posix.normalize(m[1]));
  }
  return reached;
}

// Commands that run none of the package's own code: messages, the usual native builds, and package manager checks.
const MESSAGE = /^\s*(?:(?:echo|true|exit 0)(?=\s|$)[^$`<>]*)?$/;
const BUILD = /^\s*(?:node-gyp-build(?:-[\w-]+)?\s*$|(?:node-gyp|prebuild-install|node-pre-gyp|cmake-js|prebuildify|husky|patch-package)(?=\s|$)[^$`<>]*$)/;
const RIGHT_MANAGER = /^\s*(?:npx\s+(?:-y\s+|--yes\s+)?)?only-allow\s+\w+\s*$/;

/** Is every part of this command one of these kinds? A quoted message may hold ";" or "&". */
function only(cmd, ...kinds) {
  const plain = /['\\]/.test(cmd) ? cmd : cmd.replace(/"[^"$`\n]*"/g, 'text');
  return plain.split(/[;&|\r\n]+/).every((part) => kinds.some((k) => k.test(part)));
}

export function inspectPackage({ name }, { files, links }) {
  const findings = [];
  const add = (level, id, message, file, text, at) => {
    if (findings.filter((f) => f.id === id).length >= 5) return;
    const f = { level, id, message };
    if (file) f.file = file;
    if (at !== undefined && at >= 0) {
      f.line = text.slice(0, at).split('\n').length;
      f.excerpt = visible(redact(around(text, at)));
    }
    findings.push(f);
  };

  let manifest = {};
  try { manifest = JSON.parse(files.get('package.json').toString('utf8').replace(/^\uFEFF/, '')); }
  catch { add('high', 'bad-manifest', 'package.json is missing or unreadable'); }
  if (typeof manifest !== 'object' || manifest === null) manifest = {};
  if (links.length) add('medium', 'links', `contains links to other files: ${links.slice(0, 3).join(', ')}`);

  const scripts = {};
  for (const k of ['preinstall', 'install', 'postinstall']) if (typeof manifest.scripts?.[k] === 'string') scripts[k] = manifest.scripts[k];
  // "npm run x" inside an install script runs another script from the same file.
  for (const [k, cmd] of Object.entries(scripts)) {
    for (const m of cmd.matchAll(/\b(?:npm|pnpm|yarn|bun)\s+(?:run(?:-script)?\s+)?([\w:.-]+)/g)) {
      const inner = manifest.scripts?.[m[1]];
      if (typeof inner === 'string' && !(m[1] in scripts)) scripts[`${k} > ${m[1]}`] = inner;
    }
  }
  const live = Object.fromEntries(Object.entries(scripts).filter(([, c]) => !only(c, MESSAGE)));
  if (files.has('binding.gyp') && !scripts.install && !scripts.preinstall) live['(implicit)'] = 'node-gyp rebuild';
  const gyp = files.get('binding.gyp')?.toString('utf8') ?? '';
  // The build file can run a file from this package too. Read that file as install code.
  const own = /<!@?\(\s{0,9}(node\s{1,9}([\w./-]{1,200}\.[cm]?js))\s{0,9}\)/g;
  const unusual = gyp.replace(own, (all, cmd, file) => { if (!files.has(posix.normalize(file))) return all; live[`build file (${file})`] = cmd; return ' '.repeat(all.length); });
  const commands = Object.values(live);
  const native = commands.length > 0 && commands.every((c) => only(c, MESSAGE, BUILD));
  if (commands.length) add('info', 'install-script', `runs on install: ${visible(redact(commands.join(' ; '))).slice(0, 300)}`, 'package.json');
  const odd = unusual.search(/<!@?\((?:[^)<]|<(?!!))*\b(?:curl|wget|bash|sh|python\d? -c|node (?!-p\b|-e\b|.{0,200}(?:include|nan|addon-api|napi)))/);
  if (odd !== -1) add('high', 'gyp-command', 'the native build file runs an unusual command', 'binding.gyp', gyp, odd);

  for (const [hook, cmd] of Object.entries(live)) {
    if (PIPE_SHELL.test(cmd)) add('block', 'install-pipe-shell', `the ${hook} script downloads code and runs it straight away`, 'package.json', cmd, 0);
    else if (/\b(?:curl|wget|nslookup|dig|Invoke-WebRequest|powershell|mshta|certutil)\b/i.test(cmd)) add('high', 'install-network', `the ${hook} script contacts the network from the shell`, 'package.json', cmd, 0);
    if (/\bnode\s+(?:-e|--eval)\b/.test(cmd) && cmd.length > 200) add('high', 'install-inline', `the ${hook} script holds a long inline program`, 'package.json', cmd, 0);
    if (/\bbun\s+(?:run\s+)?\S+\.[cm]?js\b|\bbunx?\s+install\b/.test(cmd)) add('medium', 'install-bun', `the ${hook} script uses a second runtime`, 'package.json', cmd, 0);
    const missing = /\bnode\s+(?!-)(\S+)/.exec(cmd)?.[1];
    if (missing && ![missing, `${missing}.js`, `${missing}/index.js`].some((p) => files.has(posix.normalize(p.replace(/['"]/g, ''))))) add('medium', 'install-missing', `the ${hook} script runs a file that isn't in the package`, 'package.json', cmd, 0);
  }

  // From GuardDog. Almost no normal package runs its own code this early. Checks for the right package manager are fine.
  if (live.preinstall && !only(live.preinstall, MESSAGE, BUILD, RIGHT_MANAGER)) add('high', 'preinstall-script', 'runs its own code before it is installed, which normal packages rarely do', 'package.json', live.preinstall, 0);

  for (const [dep, range] of Object.entries({ ...manifest.dependencies, ...manifest.optionalDependencies })) {
    if (typeof range === 'string' && /^(?:https?:|git|ssh:|[\w-]+\/[\w.-]+(?:#|$))/.test(range)) {
      add(/^https?:/.test(range) && !/github\.com|gitlab\.com|codeload/.test(range) ? 'high' : 'medium', 'off-registry-dep', `depends on code from outside npm: ${visible(dep)} from ${visible(redact(range)).slice(0, 120)}`, 'package.json');
    }
  }

  const twin = lookalike(name);
  if (twin) add('medium', 'lookalike', `the name is one character away from the popular package "${twin}"`);

  const reached = installFiles(commands, files);
  let scanned = 0;
  for (const [file, data] of files) {
    const os = magic(data);
    if (os) { add(reached.has(file) || commands.some((c) => c.includes(posix.basename(file))) ? 'high' : 'info', 'binary', `contains a ready-made ${os} program`, file); continue; }
    const inInstall = reached.has(file);
    if (!CODE.test(file) && !inInstall) {
      if (/(?:^|\/)(?:readme|agents|claude|skill)[^/]*\.md$|\.cursorrules$/i.test(file)) {
        const text = data.subarray(0, 512 * 1024).toString('utf8');
        for (const hit of findInjection(text)) add(hit.why.startsWith('contains invisible') ? 'high' : 'medium', 'agent-instructions', `text aimed at AI agents: ${hit.why}`, file, text, text.indexOf(hit.excerpt.slice(0, 10)));
      }
      continue;
    }
    if (/\.d\.[cm]?ts$/.test(file)) continue;
    if (data.length > MAX_FILE) { add('medium', 'too-large', 'code file is too large to scan', file); continue; }
    scanned++;
    const text = readText(data);
    const quiet = TEST_FILE.test(file) && !inInstall;
    const at = (re) => text.search(re);
    const has = (re) => re.test(text);
    // Large bundles mix unrelated code, so two patterns only count together when they are close.
    const small = text.length < 400_000;
    const near = (a, b, dist = 3000) => {
      const i = at(a);
      if (i === -1) return false;
      if (text.length < 20_000) return b.test(text);
      return b.test(text.slice(Math.max(0, i - dist), i + dist));
    };
    const net = has(NETWORK), proc = has(PROCESS);
    const L = (install, other) => (inInstall ? install : quiet ? 'info' : other);

    const hidden = at(HIDDEN_TEXT);
    if (hidden !== -1) {
      const run = /[\u{E0100}-\u{E01EF}\uFE00-\uFE0F]{16,}|[\u{E0001}-\u{E007F}]{16,}/u.test(text);
      add(run ? 'block' : L('medium', 'info'), 'hidden-text', run ? 'hides data in invisible characters' : 'contains invisible or direction-changing characters', file, text, hidden);
    }
    const obf = obfuscated(text);
    if (obf) add(L('block', 'high'), 'obfuscated', `code is deliberately unreadable: ${obf}`, file);
    if (has(DECODE_RUN)) add(L('block', small ? 'high' : 'medium'), 'decode-and-run', 'decodes hidden text and runs it as code', file, text, at(DECODE_RUN));
    if (inInstall && has(EVAL_CALL)) add(net ? 'high' : 'medium', 'install-eval', 'install code builds and runs code from text', file, text, at(EVAL_CALL));
    const drop = dropAddress(text, inInstall);
    if (drop !== -1) add(L('block', small || has(EXFIL_INBOX) ? 'high' : 'medium'), 'drop-address', 'sends to an address often used to collect stolen data', file, text, drop);
    if (net && near(RAW_IP, NETWORK)) add(L('high', 'medium'), 'raw-ip', 'contacts a server by number instead of name', file, text, at(RAW_IP));
    if (near(CREDENTIAL_PATHS, NETWORK)) add(L('block', 'medium'), 'credentials-network', 'reads files that hold sign-in details and uses the network', file, text, at(CREDENTIAL_PATHS));
    else if (inInstall && has(CREDENTIAL_PATHS)) add('medium', 'install-credentials', 'install code mentions files that hold sign-in details', file, text, at(CREDENTIAL_PATHS));
    if (near(ENV_DUMP, NETWORK, 1500)) add(L('block', small ? 'medium' : 'info'), 'env-network', 'collects every environment variable and uses the network', file, text, at(ENV_DUMP));
    else if (has(ENV_ALL)) add('info', 'env-all', 'reads all environment variables', file);
    const hostBits = machineDetails(text), hostAt = Math.max(at(HOST_INFO), at(OS_MODULE));
    if (inInstall && net && hostBits.size >= 2) add('high', 'machine-report', `install code reads machine details (${[...hostBits].slice(0, 4).join(', ')}) and uses the network`, file, text, hostAt);
    // Some signs only mean something in a small file, where the rest of the code can't explain them.
    const tiny = text.length < 20_000;
    if (!inInstall && !quiet && tiny && has(SENDS) && hostBits.size >= 2) add('high', 'machine-report', `reads machine details (${[...hostBits].slice(0, 4).join(', ')}) and uses the network`, file, text, hostAt);
    if (inInstall && net && proc) add('info', 'install-net-exec', 'install code uses the network and starts other programs', file);
    if (small && net && has(FETCHING) && near(RUN_TEXT, FETCHING, 1500)) add(L('block', 'high'), 'remote-code', 'downloads text and runs it as code', file, text, at(RUN_TEXT));
    if (has(SHELL_SEND)) add(inInstall ? (/\$\(|`[^`]*`|whoami|hostname|\benv\b|\/etc\/passwd/.test(text.slice(at(SHELL_SEND), at(SHELL_SEND) + 600)) ? 'block' : 'high') : quiet || !small ? 'info' : 'medium', 'shell-send', 'starts a shell command that contacts the network', file, text, at(SHELL_SEND));
    if (inInstall && /['"`][A-Za-z0-9+/]{3000,}={0,2}['"`]/.test(text)) add('high', 'install-payload', 'install code carries a large encoded payload', file, text, at(/['"`][A-Za-z0-9+/]{3000,}/));
    if (!inInstall && !quiet && /detached\s*:\s*true/.test(text) && /\.unref\(\)/.test(text) && /__dirname/.test(text)) add(small ? 'medium' : 'info', 'background-self', 'starts another file from this package in the background', file, text, at(/detached\s*:\s*true/));
    if (inInstall && net) add('medium', 'install-net', 'install code uses the network', file);
    if (inInstall && proc && /\brundll32\b|\bwscript\b|osascript|gnome-terminal|x-terminal-emulator|start cmd/i.test(text)) add('high', 'install-launch', 'install code opens a terminal or uses a system tool to start a program', file, text, at(/\brundll32\b|\bwscript\b|osascript|gnome-terminal|x-terminal-emulator|start cmd/i));
    if (inInstall && proc && /detached\s*:\s*true/.test(text) && /\.unref\(\)/.test(text)) add('high', 'install-detached', 'install code leaves a program running in the background', file, text, at(/detached\s*:\s*true/));
    if (has(PIPE_SHELL)) add(L('high', 'info'), 'pipe-shell', 'downloads a script and runs it straight away', file, text, at(PIPE_SHELL));
    if (has(REVERSE_SHELL) && (proc || /\.sh$/.test(file))) add(L('block', 'high'), 'reverse-shell', 'can hand control of the machine to a remote server', file, text, at(REVERSE_SHELL));
    if (has(CLOUD_META)) add(L('high', 'info'), 'cloud-credentials', 'contacts the address that hands out cloud credentials', file, text, at(CLOUD_META));
    if (has(PERSIST)) add(L('high', 'info'), 'persistence', 'can make itself start again after a restart', file, text, at(PERSIST));
    if (has(AGENT_ABUSE)) add(L('block', 'medium'), 'agent-abuse', 'runs an AI coding agent with its safety prompts turned off', file, text, at(AGENT_ABUSE));
    if (has(SELF_SPREAD) && near(SELF_SPREAD, /npmrc|NPM_TOKEN|_authToken/)) add(L('block', has(SPREAD_LOOP) ? 'high' : 'medium'), 'self-spread', 'can publish packages with your npm account', file, text, at(SELF_SPREAD));
    if (has(REPO_TAKEOVER) && net) add(L('block', has(SECRETS_WORKFLOW) ? 'high' : small ? 'medium' : 'info'), 'repo-takeover', 'touches GitHub workflows or searches for secrets, and uses the network', file, text, at(REPO_TAKEOVER));
    if (has(CLIPBOARD) && net) add(L('high', 'info'), 'clipboard', 'reads the clipboard and uses the network', file, text, at(CLIPBOARD));
    if (has(CRYPTO_SWAP) && /XMLHttpRequest\.prototype|window\.fetch\s*=/.test(text)) add('high', 'wallet-hook', 'intercepts web requests and crypto wallet calls', file, text, at(CRYPTO_SWAP));
    if (has(PUBLISH_CALL) && has(WRITE_MANIFEST) && has(STARTS)) add(L('block', 'high'), 'self-copy', 'rewrites its own package.json and publishes itself to npm', file, text, at(PUBLISH_CALL));
    if (has(GLOBAL_REQUIRE)) add(quiet ? 'info' : 'high', 'hidden-names', 'hides how it loads other code', file, text, at(GLOBAL_REQUIRE));
    else if (has(HIDDEN_NAMES)) add(L('block', 'high'), 'hidden-names', 'hides the names of modules or addresses it uses', file, text, at(HIDDEN_NAMES));
    else if (tiny) {
      const pieces = hiddenWords(text);
      if (pieces !== -1) add(quiet ? 'info' : 'high', 'hidden-names', 'hides commands, modules or addresses in pieces or code', file, text, pieces);
    }
    if (has(LOGIN_FILES)) add(L('high', 'info'), 'login-files', 'can make itself start when you sign in', file, text, at(LOGIN_FILES));
    if (tiny && has(RUN_REPLY) && has(SENDS) && proc) add(L('block', 'high'), 'remote-command', 'runs what a server sends back as a command', file, text, at(RUN_REPLY));
    if (inInstall && has(NO_CERT_CHECK)) add('medium', 'no-cert-check', 'install code stops checking who it is talking to', file, text, at(NO_CERT_CHECK));
    if (has(PROGRAM_URL) && has(STARTS) && (inInstall || tiny)) add(quiet ? 'info' : 'high', 'program-download', 'links to a Windows program and can start programs', file, text, at(PROGRAM_URL));
    if (tiny && has(SYSTEM_USERS) && has(SENDS)) add(quiet ? 'info' : 'high', 'system-users', 'reads the list of user accounts and uses the network', file, text, at(SYSTEM_USERS));
    if (tiny && has(DECODES) && (has(EVALS) || (has(HIDDEN_EVALS) && !has(WASM)))) add(quiet ? 'info' : 'high', 'decode-and-eval', 'decodes text and builds code from text', file, text, at(HIDDEN_EVALS) === -1 ? at(EVALS) : at(HIDDEN_EVALS));
  }
  if (files.size <= 2 && !scanned) add('medium', 'empty', 'an empty package, often used to hold a name');
  else if (!scanned && commands.length === 0) add('info', 'no-code', 'contains no code that this scanner reads');
  return { findings, manifest, scripts: live, native, reached: [...reached] };
}
