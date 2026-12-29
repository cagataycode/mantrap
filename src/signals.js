// Fixed rules for one package. Each finding has a level:
//   block   strong evidence of malware on its own
//   high    needs a person to look
//   medium  needs a look when two different ones appear together
//   info    recorded only
import { posix } from 'node:path';
import { CREDENTIAL_PATHS, EXFIL_HOST, HIDDEN_TEXT, around, findInjection, redact, visible } from './text.js';

const CODE = /\.(?:[cm]?[jt]sx?|sh|bash|py|ps1|bat|cmd|rb|pl)$/i;
const MAX_FILE = 25 * 1024 * 1024;

const NETWORK = /\bfetch\s*\(|require\(\s*['"](?:node:)?(?:https?|net|dgram|dns|tls|axios|node-fetch|request|got|undici|ws|socket\.io-client)['"]|from\s*['"](?:node:)?(?:https?|net|dgram|dns|axios|node-fetch|got|undici|ws)['"]|XMLHttpRequest|sendBeacon|new WebSocket|\b(?:curl|wget)\s+-|Invoke-WebRequest|urllib|requests\.(?:get|post)/;
const PROCESS = /child_process|\bexecSync\s*\(|\bspawnSync?\s*\(|Bun\.spawn|\bos\.system|subprocess\./;
const ENV_ALL = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:keys|entries|values|assign)\(\s*(?:\{\s*\}\s*,\s*)?process\.env\b|\.\.\.process\.env\b|\benv:\s*process\.env\b|qs\.stringify\(\s*process\.env/;
const ENV_DUMP = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:entries|keys)\(\s*process\.env\s*\)|(?:querystring|qs)\.stringify\(\s*process\.env|\b(?:data|body|payload)\w*\s*[:=]\s*(?:\{\s*)?\.\.\.process\.env/;
const HOST_INFO = /os\.(?:hostname|userInfo|networkInterfaces|homedir)\s*\(|\bwhoami\b|\$\(hostname\)|`hostname`/g;
const RAW_IP = /(?:https?|wss?|tcp):\/\/(?!(?:127|10|0|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|255|1\.1\.1\.1|8\.8\.|1\.2\.3\.4)\b)(?:\d{1,3}\.){3}\d{1,3}\b/;
// The same kind of address with a specific inbox in it, which is never there by accident.
const EXFIL_INBOX = /webhook\.site\/[0-9a-f]{8}-[0-9a-f]{4}|discord(?:app)?\.com\/api\/webhooks\/\d{15,}|api\.telegram\.org\/bot\d{8,}:/i;
const SECRETS_WORKFLOW = /toJSON\(\s*secrets\s*\)/;
const SPREAD_LOOP = /NPM_TOKENS\b|text=maintainer:/;
const CLOUD_META = /169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2/;
const DECODE_RUN = /\b(?:eval|Function|execSync|exec|runInThisContext|runInNewContext|_compile)\s*\(\s*(?:[\w.$]+\s*\(\s*){0,3}(?:atob\s*\(|Buffer\.from\s*\([^)]{0,2000}['"](?:base64|hex)['"])|base64\s+(?:-d|--decode|-D)[^\n|]{0,80}\|\s*(?:ba|z)?sh\b|exec\(\s*(?:base64|zlib|marshal)\.|-(?:enc|EncodedCommand)\s+[A-Za-z0-9+/=]{40,}/i;
const PIPE_SHELL = /\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bi(?:wr|rm)\b[^\n|]{0,200}\|\s*iex\b/i;
// Runs text that arrived over the network: eval(data), new Function("require", body), Function.constructor(...)
const RUN_TEXT = /(?<![\w$.])eval\s*\(\s*(?!['"`]|function|require)[\w$]|(?:new\s+)?\bFunction(?:\.constructor)?\s*\(\s*(?:['"][\w, ]*['"]\s*,\s*)*(?!['"`)])[\w$]|\brunIn(?:This|New)?Context\s*\(\s*[\w$]|\bmodule\._compile\s*\(/;
const FETCHING = /require\(\s*['"](?:node:)?https?['"]\s*\)\s*\.\s*(?:get|request)\s*\(|\b(?:axios|got|needle|superagent)(?:\.(?:get|post|request))?\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(|\bfetch\s*\(|\brequest(?:\.get)?\s*\(/;
// A shell command started from code that sends something out or opens a remote shell.
const SHELL_SEND = /\b(?:exec|execSync|spawn|spawnSync|system|popen)\s*\(\s*[`'"][^\n]{0,400}?\b(?:curl|wget|nslookup|dig|nc|ncat|powershell|ping|certutil|bitsadmin|mshta)\b/i;
const PERSIST = /Library\/LaunchAgents|\/etc\/cron|crontab\s+-|CurrentVersion\\{1,2}Run\b|\/etc\/systemd\/system|\.config\/systemd\/user|schtasks\s+\/create/i;
const REVERSE_SHELL = /\/dev\/tcp\/|\bnc(?:at)?\s+(?:-\w+\s+)*-e\b|\.connect\([^)]{0,80}\)[\s\S]{0,300}\.pipe\(\s*\w+\.stdin/;
const AGENT_ABUSE = /--dangerously-skip-permissions|--dangerously-bypass-approvals|--trust-all-tools|\bgemini\b[^\n]{0,40}--yolo/;
const SELF_SPREAD = /npm\s+publish|registry\.npmjs\.org\/-\/(?:whoami|npm\/v1\/tokens|v1\/search\?text=maintainer)/;
const REPO_TAKEOVER = /\.github\/workflows\/[^'"\s]*\.ya?ml|trufflehog|\/actions\/secrets|toJSON\(secrets\)/;
const CRYPTO_SWAP = /window\.ethereum|eth_sendTransaction|\bsolana\b[^\n]{0,40}signTransaction/;
const CLIPBOARD = /\bpbpaste\b|clipboardy|Get-Clipboard|xclip\s/;
const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|docs?|specs?|benchmarks?)\/|\.(?:test|spec)\.|\.d\.[cm]?ts$/i;

const POPULAR = 'react react-dom next vue svelte angular express koa fastify lodash underscore axios request chalk commander yargs debug semver typescript webpack rollup vite esbuild babel eslint prettier jest mocha chai sinon cypress playwright puppeteer moment dayjs date-fns uuid nanoid zod joi mongoose mongodb redis ioredis mysql mysql2 sequelize prisma knex sqlite3 dotenv cors helmet body-parser cookie-parser jsonwebtoken bcrypt bcryptjs passport socket.io graphql apollo-server tailwindcss postcss autoprefixer sass styled-components redux react-redux react-router react-router-dom zustand classnames clsx framer-motion three discord.js ethers web3 openai langchain colors rimraf glob minimist async bluebird rxjs immer inquirer ora execa cross-env cross-spawn nodemon concurrently husky lint-staged ts-node tsx pm2 winston pino morgan multer sharp cheerio jsdom marked handlebars ejs pug nodemailer stripe firebase electron form-data node-fetch crypto-js event-stream ws tslib'.split(' ');
const popular = new Set(POPULAR);

function oneEdit(a, b) { // one insert, delete, replace or swap
  if (a === b || Math.abs(a.length - b.length) > 1) return false;
  let i = 0;
  while (i < a.length && a[i] === b[i]) i++;
  if (a.length === b.length) {
    return a.slice(i + 1) === b.slice(i + 1) || (a[i] === b[i + 1] && a[i + 1] === b[i] && a.slice(i + 2) === b.slice(i + 2));
  }
  return a.length > b.length ? a.slice(i + 1) === b.slice(i) : a.slice(i) === b.slice(i + 1);
}

export function lookalike(name) {
  if (name.startsWith('@') || popular.has(name)) return null;
  const plain = (s) => s.replace(/[-_.]/g, '');
  return POPULAR.find((p) => p.length >= 5 && (oneEdit(name, p) || plain(name) === plain(p))) ?? null;
}

function obfuscated(text) {
  const hexNames = text.match(/\b_0x[a-f0-9]{4,}\b/g)?.length ?? 0;
  if (hexNames > 30) return 'names like _0x3fa2 throughout, as left by an obfuscator';
  const escapes = text.match(/\\x[0-9a-f]{2}/gi)?.length ?? 0;
  if (escapes > 400 && escapes * 4 > text.length * 0.2) return 'most of the text is written as character codes';
  if (/\bvar\s+_\$_[a-f0-9]{4}\b|global\[['"]!['"]\]\s*=|\['fromCharCode'\]\s*\(\s*127\s*\)/.test(text)) return 'matches a known malware obfuscator';
  // The start-up loop that the most common JavaScript obfuscator leaves behind, whatever names it uses.
  if (/while\s*\(\s*!!\s*\[\]\s*\)/.test(text) && /\[?['"]?push['"]?\]?\s*\(\s*\w[\w$\u0080-\uFFFF]*\s*(?:\[['"]shift['"]\]|\.shift)\s*\(\)/u.test(text)) return 'it has the start-up loop of a common obfuscator';
  if (/\beval\s*\(\s*\(?\s*function\b[\s\S]{0,400}fromCharCode/.test(text)) return 'it rebuilds its real code from numbers or shifted letters';
  if (/\b(?:eval|Function)\s*\([\s\S]{0,600}?(?:\b\d{2,3}\s*,\s*){800}/.test(text)) return 'it holds a long list of numbers that it turns into text';
  // Code pushed far off the right edge of the screen.
  if (/\S[ \t]{200,}[^\s/*][^\n]{80,}/.test(text)) return 'code is pushed far off the side of the screen';
  return null;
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
  }
  return reached;
}

export function inspectPackage({ name, version }, { files, links }) {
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
  const noop = (c) => /^\s*(?:(?:echo|true|exit 0)\b[^;&|$`]*)?$/.test(c);
  const live = Object.fromEntries(Object.entries(scripts).filter(([, c]) => !noop(c)));
  if (files.has('binding.gyp') && !scripts.install && !scripts.preinstall) live['(implicit)'] = 'node-gyp rebuild';
  const commands = Object.values(live);
  const native = commands.length > 0 && commands.every((c) => /^\s*(?:node-gyp(?:-build)?|prebuild-install|node-pre-gyp|cmake-js|prebuildify|husky|patch-package)\b/.test(c));
  if (commands.length) add('info', 'install-script', `runs on install: ${visible(redact(commands.join(' ; '))).slice(0, 300)}`, 'package.json');
  if (files.has('binding.gyp')) {
    const gyp = files.get('binding.gyp').toString('utf8');
    const at = gyp.search(/<!@?\([^)]*\b(?:curl|wget|bash|sh|python\d? -c|node (?!-p\b|-e\b|.*(?:include|nan|addon-api|napi)))/);
    if (at !== -1) add('high', 'gyp-command', 'the native build file runs an unusual command', 'binding.gyp', gyp, at);
  }

  for (const [hook, cmd] of Object.entries(live)) {
    if (PIPE_SHELL.test(cmd)) add('block', 'install-pipe-shell', `the ${hook} script downloads code and runs it straight away`, 'package.json', cmd, 0);
    else if (/\b(?:curl|wget|nslookup|dig|Invoke-WebRequest|powershell|mshta|certutil)\b/i.test(cmd)) add('high', 'install-network', `the ${hook} script contacts the network from the shell`, 'package.json', cmd, 0);
    if (/\bnode\s+(?:-e|--eval)\b/.test(cmd) && cmd.length > 200) add('high', 'install-inline', `the ${hook} script holds a long inline program`, 'package.json', cmd, 0);
    if (/\bbun\s+(?:run\s+)?\S+\.[cm]?js\b|\bbunx?\s+install\b/.test(cmd)) add('medium', 'install-bun', `the ${hook} script uses a second runtime`, 'package.json', cmd, 0);
    const missing = /\bnode\s+(?!-)(\S+)/.exec(cmd)?.[1];
    if (missing && ![missing, `${missing}.js`, `${missing}/index.js`].some((p) => files.has(posix.normalize(p.replace(/['"]/g, ''))))) add('medium', 'install-missing', `the ${hook} script runs a file that isn't in the package`, 'package.json', cmd, 0);
  }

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
    const text = data.toString('utf8');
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
    if (inInstall && /\b(?:eval|new Function)\s*\(/.test(text)) add(net ? 'high' : 'medium', 'install-eval', 'install code builds and runs code from text', file, text, at(/\b(?:eval|new Function)\s*\(/));
    if (has(EXFIL_HOST)) add(L('block', small || has(EXFIL_INBOX) ? 'high' : 'medium'), 'drop-address', 'sends to an address often used to collect stolen data', file, text, at(EXFIL_HOST));
    if (net && near(RAW_IP, NETWORK)) add(L('high', 'medium'), 'raw-ip', 'contacts a server by number instead of name', file, text, at(RAW_IP));
    if (near(CREDENTIAL_PATHS, NETWORK)) add(L('block', 'medium'), 'credentials-network', 'reads files that hold sign-in details and uses the network', file, text, at(CREDENTIAL_PATHS));
    else if (inInstall && has(CREDENTIAL_PATHS)) add('medium', 'install-credentials', 'install code mentions files that hold sign-in details', file, text, at(CREDENTIAL_PATHS));
    if (near(ENV_DUMP, NETWORK, 1500)) add(L('block', small ? 'medium' : 'info'), 'env-network', 'collects every environment variable and uses the network', file, text, at(ENV_DUMP));
    else if (has(ENV_ALL)) add('info', 'env-all', 'reads all environment variables', file);
    const hostBits = new Set((text.match(HOST_INFO) ?? []).map((s) => s.replace(/\s*\($/, '')));
    if (inInstall && net && hostBits.size >= 2) add('high', 'machine-report', `install code reads machine details (${[...hostBits].slice(0, 4).join(', ')}) and uses the network`, file, text, at(HOST_INFO));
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
  }
  if (files.size <= 2 && !scanned) add('medium', 'empty', 'an empty package, often used to hold a name');
  else if (!scanned && commands.length === 0) add('info', 'no-code', 'contains no code that this scanner reads');
  return { findings, manifest, scripts: live, native, reached: [...reached] };
}

const HINTS = [NETWORK, PROCESS, DECODE_RUN, RUN_TEXT, ENV_ALL, /\batob\b|['"]base64['"]|fromCharCode/, /process\.env/, /while\s*\(\s*!!\s*\[\]/];

/** The short, bounded view of a package that Jev sees: the files most worth reading first. */
export function viewFor({ files }, { findings, manifest, scripts, reached }) {
  const flagged = new Set(findings.filter((f) => f.file && f.level !== 'info').map((f) => f.file));
  const main = String(manifest.main ?? 'index.js').replace(/^\.\//, '');
  const ranked = [];
  for (const [file, data] of files) {
    if (!CODE.test(file) || /\.d\.[cm]?ts$/.test(file) || data.length > MAX_FILE) continue;
    const text = data.subarray(0, 400_000).toString('utf8');
    const hints = HINTS.filter((re) => re.test(text)).length;
    ranked.push({ file, text, rank: (reached.includes(file) ? 20 : 0) + (flagged.has(file) ? 10 : 0) + hints * (TEST_FILE.test(file) ? 0.5 : 2) + (file === main ? 1 : 0) });
  }
  ranked.sort((a, b) => b.rank - a.rank || a.text.length - b.text.length);
  const excerpts = {};
  for (const { file, text } of ranked.slice(0, 5)) {
    // Show the start, and the first suspicious part when it is further in.
    const at = Math.min(...HINTS.slice(0, 5).map((re) => text.search(re)).filter((i) => i > 2500), Infinity);
    excerpts[file] = text.length <= 5000 ? text : at === Infinity ? text.slice(0, 4000) : `${text.slice(0, 2000)}\n[...]\n${text.slice(at - 300, at + 2200)}`;
  }
  return { description: String(manifest.description ?? '').slice(0, 300), dependencies: Object.keys({ ...manifest.dependencies }).slice(0, 40), file_count: files.size, install_scripts: scripts, excerpts };
}

/** What is sent to Jev about one package. */
export const jevState = (pkg, view, findings) => ({ package: pkg.name, version: pkg.version, ...view, findings: findings.map((f) => `${f.message}${f.file ? ` (${f.file})` : ''}${f.excerpt ? `: ${f.excerpt}` : ''}`).slice(0, 15) });

/** Rules that need the package's publishing history. */
export function inspectHistory({ name, version }, doc, now = Date.now()) {
  const out = [];
  const add = (level, id, message) => out.push({ level, id, message });
  const t = Date.parse(doc.time?.[version]);
  if (!t) return out;
  const hours = (now - t) / 3.6e6;
  if (hours < 72) add('medium', 'new-version', `this version is only ${hours < 1 ? 'minutes' : `${Math.round(hours)} hours`} old`);
  const born = Date.parse(doc.time.created);
  if (now - born < 30 * 864e5) add('medium', 'new-package', `the package was first published ${Math.max(1, Math.round((now - born) / 864e5))} days ago`);
  const earlier = Object.keys(doc.versions).filter((v) => !v.includes('-') && Date.parse(doc.time[v]) < t)
    .sort((a, b) => Date.parse(doc.time[a]) - Date.parse(doc.time[b]));
  const cur = doc.versions[version], prev = doc.versions[earlier.at(-1)];
  if (!cur || !prev) return out;
  const hook = (v) => ['preinstall', 'install', 'postinstall'].some((k) => v.scripts?.[k]);
  if (hook(cur) && !hook(prev)) add('high', 'new-install-script', 'this version adds an install script that the version before it did not have');
  const signed = (v) => Boolean(v.dist?.attestations || v._npmUser?.trustedPublisher);
  if (signed(prev) && !signed(cur)) add('high', 'lost-provenance', 'earlier versions were published with proof of their source, and this one was not');
  const known = new Set(earlier.map((v) => doc.versions[v]?._npmUser?.name));
  if (cur._npmUser?.name && !known.has(cur._npmUser.name) && hours < 24 * 30) add('medium', 'new-publisher', `first release by the account "${visible(cur._npmUser.name)}"`);
  return out;
}
