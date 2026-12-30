// Fixed rules for shell commands.
import { CREDENTIAL_PATHS, EXFIL_HOST } from '../shared/text.js';
import { codeRules, hiddenRules } from './code-rules.js';
import { isRoot, place, writes } from './places.js';
import { couldBe, SECRET_FILE, secretsIn, signInFile } from './secrets.js';
import { commands } from './shell.js';
import { sqlRules } from './sql-rules.js';
import { systemRules } from './system-rules.js';
import { theftRules } from './theft-rules.js';
import { toolRules } from './tool-rules.js';

const MAX_PATH = 5000; // a longer word can't name a file
const secretFile = (a) => a.length < MAX_PATH && SECRET_FILE.test(a);

export const NET = /^(?:curl|wget|nc|ncat|netcat|http|https|xh|telnet|ftp)$/;
const SEND = /^(?:-d|-F|-T|--data.*|--form.*|--upload-file.*|--json|--post-file.*|--post-data.*|--body-.*)$/;
const SHORT_SEND = /^-[sSfLkgivN]*[dFT]/; // -d, or -sd@file
const COPIES = /^(?:scp|rsync|sftp|rcp|croc|wormhole|magic-wormhole)$/;
const LOCAL = /^(?:https?:\/\/)?(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?:[:/]|$)/;

const PRINTS = /^(?:cat|bat|less|more|head|tail|strings|base64|xxd|nl|tac|grep|egrep|rg|awk|sed|jq|yq|cut|sort|diff|open|code|Get-Content|gc|type|od|hexdump|rev|fold|paste|column|dd|tr)$/i;
const SECRET_VARIABLE = /\$\w*(?:TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|PRIVATE_KEY|ACCESS_KEY)\w*/;
const SECRET_WORD = /secret|token|passw|pwd|key|cred|auth|\.\*/i;
// Tools that print a stored secret. Saving the answer in a variable, as in X=$(...), is fine.
const VAULTS = /\b(?:gcloud\s+secrets\s+versions\s+access|aws\s+secretsmanager\s+get-secret-value|aws\s+ssm\s+get-parameters?\b[^\n|;&]{0,300}--with-decryption|vault\s+(?:kv\s+get|read)|op\s+(?:read|item\s+get)|gh\s+auth\s+token|security\s+find-(?:generic|internet)-password\b[^\n|;&]{0,300}\s-w|kubectl\s+get\s+secrets?\b[^\n|;&]{0,300}\s(?:-o|--output)[= ]?(?:ya?ml|json|go-template)|heroku\s+config\b|gpg2?\s[^\n|;&]{0,200}--export-secret-(?:sub)?keys|(?:^|[\s;&|(])pass\s+show\s)/;

const couldBeEnv = (name) => name !== '.*' && couldBe(name)('.env');

/** Does this command show secrets to the agent? */
function shows(prog, args, later, toFile) {
  if (prog === 'env' || prog === 'printenv') {
    if (args.some((a) => !a.startsWith('-'))) return args.some((a) => SECRET_WORD.test(a));
    if (later.some((c) => (/awk$/.test(c.words[0]) && c.words.includes('-F=') && /print \$1\b/.test(c.words.join(' ')) && !/\$[02-9]/.test(c.words.join(' '))) || (c.words[0] === 'cut' && /-d ?=.* -f ?1$/.test(c.words.join(' '))))) return false; // names only
    return !later.some((c) => /^(?:e?grep|rg)$/.test(c.words[0]) && !c.words.slice(1).some((a) => SECRET_WORD.test(a) || /^-\w*v/.test(a)));
  }
  if (/^(?:echo|printf)$/.test(prog)) return !later.length && !toFile && args.some((a) => SECRET_VARIABLE.test(a));
  const files = args.map((a) => (/^\.[^\/]{0,20}$/.test(a.split('/').pop()) && couldBeEnv(a.split('/').pop()) ? '.env' : a.replace(/^if=/, '')));
  if (prog === '=') return args.some((a) => secretFile(a)); // $(<.env)
  if (prog === 'git') return /^(?:show|log|diff|grep|cat-file)$/.test(args[0]) && files.some((a) => secretFile(a)) && (args[0] !== 'log' || args.some((a) => /^(?:-p|--patch|-\w*p)$/.test(a)));
  if (!PRINTS.test(prog) || (prog === 'sed' && args.some((a) => /^(?:-i|--in-place)/.test(a))) || (/grep$|^rg$/.test(prog) && args.some((a) => /^-\w*[qcl]/.test(a)))) return false;
  return files.some((a) => secretFile(a));
}

const ACCOUNTS = /^\/(?:private\/)?etc\/(?:g?shadow-?|master\.passwd|sudoers)$/;
const SHELL = /^(?:ba|z|da|k|a|fi)?sh$/;
/** Does this program run the text that is piped to it? `python3 -m json.tool` and `bash script.sh` don't. */
function runsInput(cmd) {
  const [prog, ...args] = cmd.words;
  if (SHELL.test(prog)) return cmd.stdin === true;
  if (/^(?:iex|invoke-expression)$/i.test(prog)) return true;
  return /^(?:python[\d.]*|node|perl|ruby|php|osascript)$/.test(prog) && (cmd.stdin === true || args.every((a) => a === '-'));
}
/** File names in arguments such as @file, name=@file and --post-file=file. */
const files = (args) => args.flatMap((a) => { const m = /^(?:-[sSfLkgivN]*[dFT]|--[\w-]+=|[\w.[\]-]+=)?@?([^@].*)$/s.exec(a); return m && m[1] !== a ? [a, m[1].replace(/^[\w.[\]-]+=@/, '')] : [a]; });
const holdsSecrets = (a) => CREDENTIAL_PATHS.test(a) || secretFile(a.replace(/;.*$/, '')) || /(?:^|\/)\.(?:ssh|aws|gnupg|kube)\/?$/.test(a);
const KEY_FILE = /\.(?:pem|key|p12|pfx|jks|keystore|kdbx|ppk)$/i;
/** Prints every environment variable. */
const printsEnv = ({ words: [prog, ...args] }) => (/^(?:env|set)$/.test(prog) && !args.length) || (prog === 'env' && args.every((a) => a.startsWith('-'))) || (prog === 'printenv' && args.every((a) => a.startsWith('-'))) || (/^(?:export|declare)$/.test(prog) && args.every((a) => /^-[px]+$/.test(a)));
const picks = (c) => /grep$|^rg$/.test(c.words[0]) && !c.words.some((a) => /^-\w*v/.test(a));
const readsSecrets = (c) => [...c.words.slice(1), ...c.redirects.filter((r) => r.op === '<').map((r) => r.to)].some(holdsSecrets);
const dumps = (c) => /^(?:pg_dump(?:all)?|mysqldump|mongodump)$/.test(c.words[0]) || (c.words[0] === 'git' && /^(?:archive|bundle)$/.test(c.words[1] ?? '')) || (c.words[0] === 'tar' && c.words.slice(1, 3).some((a) => /^-?\w*c/.test(a)));

/** Sending data to another machine. */
function sending(cmd, before, { deny, warn }, dumped, copied) {
  const [prog, ...args] = cmd.words;
  if (prog === 'ssh' && (before.some(readsSecrets) || cmd.redirects.some((r) => r.op === '<' && holdsSecrets(r.to)))) warn('credential-net', 'copies a file that holds secrets to another machine');
  if (prog === 'dig' || prog === 'nslookup' || prog === 'host') { if (cmd.subs.length && args.some((a) => /\$\(\)\.\w/.test(a))) warn('data-send', 'hides data in the name it looks up'); return; }
  if (COPIES.test(prog)) {
    const paths = args.filter((a, n) => !a.startsWith('-') && !/^-(?:i|F|o|e)$/.test(args[n - 1] ?? ''));
    if (paths.slice(0, -1).some((a) => !/^[^/]+:/.test(a) && (holdsSecrets(a) || KEY_FILE.test(a))) && /^[^/]+:/.test(paths.at(-1))) warn('credential-net', 'copies a file that holds secrets to another machine');
    return;
  }
  if (!NET.test(prog)) return;
  const local = args.some((a) => LOCAL.test(a));
  const named = files(args.filter((a, n) => !/^(?:-o|-O|--output|-K|--netrc-file|--cacert|--cert|-E|--key|-H|--header)$/.test(args[n - 1] ?? '')));
  const creds = named.some((a) => CREDENTIAL_PATHS.test(a)), secret = named.some((a) => copied.has(a) || secretFile(a.replace(/;.*$/, '')));
  const sends = args.some((a) => SEND.test(a) || SHORT_SEND.test(a));
  if (sends && (creds || (secret && !local))) deny('credential-send', 'uploads a file that holds sign-in details');
  else if (creds || (secret && sends)) warn('credential-net', 'uses a file that holds sign-in details in a network command');
  if (!local && args.some((a) => /^https?:/.test(a) && SECRET_VARIABLE.test(a.split('?')[1] ?? ''))) warn('credential-net', 'puts a secret in a web address, where logs keep it');
  if (args.some((a) => EXFIL_HOST.test(a))) warn('drop-address', 'contacts an address often used to collect stolen data');
  if (local) return;
  const input = cmd.redirects.some((r) => r.op === '<' && holdsSecrets(r.to));
  const piped = before.some(printsEnv) && !before.some(picks) ? 'env' : before.some(readsSecrets) ? 'file' : null;
  const stdin = !/^(?:curl|wget|http|https|xh)$/.test(prog) || sends;
  if (stdin && piped === 'env') deny('env-send', 'sends your environment variables to another machine');
  if (sends && before.some((c) => /^(?:pbpaste|wl-paste|history)$/.test(c.words[0]) || (/^(?:xclip|xsel)$/.test(c.words[0]) && c.words.some((a) => /^-(?:o|-output)/.test(a))))) warn('data-send', 'sends what you copied or typed to another machine');
  if (input || (stdin && piped === 'file')) deny('credential-send', 'sends a file that holds sign-in details to another machine');
  else if ((stdin && before.some(dumps)) || (sends && named.some((a) => dumped.has(a)))) warn('data-send', 'sends a copy of your code, files or database to another machine');
  if (sends && args.some((a) => /\$\(\)/.test(a) && !/^(?:Authorization|x-api-key|apikey)/i.test(a)) && cmd.subs.some((c) => (printsEnv(c) && !c.pipe.some((s) => s.run?.some(picks))) || (/^(?:cat|base64|head|tail|gzip|tar)$/.test(c.words[0]) && readsSecrets(c)))) deny('credential-send', 'sends secrets to another machine');
}

/** Runs whatever it reads: a shell without a script, or a command taken from a variable. */
const takesOrders = (c) => (SHELL.test(c.words[0]) && (c.stdin || c.words.includes('-i'))) || c.words[0] === 'eval' || /^\$\w/.test(c.path);
/** Giving another machine a shell on this one. */
function shellFor(cmd, before, { deny, warn }, cmds) {
  const [prog, ...args] = cmd.words;
  const say = () => deny('reverse-shell', 'hands control of this machine to another one');
  const tcp = cmd.redirects.filter((r) => /^\/dev\/(?:tcp|udp)\//.test(r.to));
  if (tcp.length) { // opening a connection to see if a port answers is common, so a shell has to use it
    const remote = tcp.some((r) => !/^\/dev\/(?:tcp|udp)\/(?:localhost|127\.|\$)/.test(r.to));
    if (SHELL.test(prog) || (/^(?:exec|=)$/.test(prog) && cmds.some(takesOrders))) say();
    else if (remote && [cmd, ...before].some((c) => readsSecrets(c) || printsEnv(c))) deny('credential-send', 'sends secrets to another machine');
    else if (remote && !/^(?:exec|=|echo|printf|true|:)$/.test(prog) && !cmd.redirects.some((r) => r.to === '/dev/null')) warn('data-send', 'sends data straight to another machine');
  }
  if (/^(?:nc|ncat|netcat)$/.test(prog) && args.some((a) => /^(?:-\w*[ec]|--(?:sh-)?exec)$/.test(a)) && args.some((a) => /sh$|sh\s|cmd|powershell/.test(a))) say();
  if (prog === 'socat' && args.some((a) => /^(?:exec|system):/i.test(a)) && args.some((a) => /^(?:tcp|openssl|udp|sctp)/i.test(a))) say();
  if ((/^(?:nc|ncat|netcat|telnet)$/.test(prog) || (prog === 'openssl' && args[0] === 's_client')) && before.some((c) => SHELL.test(c.words[0]) && takesOrders(c))) say();
}

// This guard's own files and settings, or the folder that holds them.
const GUARD = /(?:^|\/)(?:\.mantrap(?:\/|$)|\.claude(?:\/settings[^/]*)?\/?$)/i;
const MAX_COMMANDS = 1000;
const MAX_STAGES = 40; // in one pipeline

/** Fixed rules for one shell command line. */
export function shellFindings(line, cwd = process.cwd()) {
  const out = [];
  const add = (level) => (id, message) => { if (!out.some((f) => f.id === id && f.message === message)) out.push({ level, id, message }); };
  const deny = add('block'), warn = add('high');
  if (/\$env:|\b[A-Z][:]\\|\bGet-Content\b/i.test(line)) line = line.replace(/\\/g, '/'); // Windows paths
  let cmds = commands(line);
  const dumped = new Set(), copied = new Set();
  if (cmds.length > MAX_COMMANDS || cmds.some((c) => c.pipe.length > MAX_STAGES)) {
    warn('hidden-command', 'is too long to check fully');
    if (cmds.length > MAX_COMMANDS) cmds = [...cmds.slice(0, MAX_COMMANDS / 2), ...cmds.slice(-MAX_COMMANDS / 2)];
    cmds = cmds.filter((c) => c.at < MAX_STAGES);
  }
  for (const cmd of cmds) {
    const [prog, ...args] = cmd.words;
    const before = cmd.pipe.slice(0, cmd.at).flatMap((s) => s.run ?? []);
    const later = cmd.pipe.slice(cmd.at + 1).flatMap((s) => s.run ?? []);
    const say = { deny, warn, cwd, wipes: (p) => isRoot(p, cmd, cwd) };
    systemRules(cmd, say);
    theftRules(cmd, say);
    toolRules(cmd, say);
    sqlRules(cmd, say);
    codeRules(cmd, say);
    hiddenRules(cmd, say);
    sending(cmd, before, say, dumped, copied);
    if (/^(?:cp|mv|ln|install|cat|base64|gzip|zip|openssl)$/.test(prog) && readsSecrets(cmd)) for (const f of writes(cmd)) copied.add(f);
    if (dumps(cmd)) for (const f of [...writes(cmd), ...args.map((a) => a.replace(/^--(?:file|result-file|output)=/, ''))]) dumped.add(f);
    for (const a of args) { const m = /\\copy\b[^;]{0,500}?\bto\s{1,20}'?([^\s';]{1,300})/i.exec(a); if (m) dumped.add(m[1]); }
    shellFor(cmd, before, say, cmds);
    if (cmd.at && runsInput(cmd)) {
      if (before.some((c) => c.fetched || [c, ...c.subs].some((x) => /^(?:curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)$/i.test(x.words[0])))) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
      if (before.some((c) => /^(?:base64|xxd|openssl)$/.test(c.words[0]) && c.words.some((a) => /^-\w*[dDr]$|^--decode/.test(a)))) deny('hidden-command', 'decodes hidden text and runs it');
    }
    const read = cmd.redirects.filter((r) => r.op === '<').map((r) => r.to);
    if (!NET.test(prog) && [...args, ...read].some(signInFile) && (PRINTS.test(prog) || /^(?:cp|mv|tar|zip|gzip|install|openssl)$/.test(prog))) warn('credential-read', 'reads a file that holds sign-in details');
    if (writes(cmd).some((f) => /(?:^|\/)\.?mcp\.json$/.test(f))) warn('connected-tools', 'changes which outside programs the agent is connected to');
    if (!cmd.elsewhere && !/^(?:ls|stat|test|\[|echo|chmod|chown|visudo)$/.test(prog) && [...args, ...cmd.redirects.filter((r) => r.op === '<').map((r) => r.to)].some((a) => ACCOUNTS.test(a))) warn('credential-read', 'reads or changes the file that holds account passwords or rights');
    if (PRINTS.test(prog) && args.some((a) => copied.has(a))) warn('secret-print', 'shows stored secrets to the agent');
    if (shows(prog, [...args, ...read], later, writes(cmd).length > 0)) warn('secret-print', 'shows stored secrets to the agent');
    const changed = [...writes(cmd), ...(/^(?:rm|unlink|mv|chmod|python[\d.]*|node|perl)$/.test(prog) ? [...args, ...(cmd.found?.paths ?? [])] : [])];
    if ((!cmd.elsewhere && changed.some((a) => /\.mantrap\b|\.claude\/settings/.test(a) || GUARD.test(place(a, cmd, cwd) ?? a))) || (prog === 'mantrap' && args[0] === 'unhook') || (/^(?:pkill|killall)$/.test(prog) && args.some((a) => /mantrap/.test(a)))) warn('guard-change', 'changes the settings that keep this guard on');
  }
  if (VAULTS.test(line.replace(/(?<!\w)\w{1,100}="?\$\([^()]{0,1000}\)"?/g, ''))) warn('secret-print', 'shows a stored secret to the agent');
  const kinds = secretsIn(line);
  if (kinds.length) warn('secret-in-command', `contains a secret (${kinds.join(', ')})`);
  if (/\bTCPClient\b/i.test(line) && /\b(?:iex|Invoke-Expression)\b/i.test(line)) deny('reverse-shell', 'hands control of this machine to another one');
  if (/(?:^|[\s;&|({])([\w:.-]{1,40})\s{0,5}\(\)\s{0,5}\{\s{0,5}\1\s{0,5}\|\s{0,5}\1\s{0,5}&/.test(line)) deny('fork-bomb', 'starts copies of itself until this machine stops responding');
  if (/\b(?:iex|Invoke-Expression)\b/i.test(line) && /\b(?:irm|iwr|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b/i.test(line)) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
  return out;
}
