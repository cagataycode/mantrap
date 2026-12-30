// Code given on the command line, such as python -c or a script piped to node, and commands that are hidden.
import { CREDENTIAL_PATHS } from '../shared/text.js';
import { SECRET_FILE } from './secrets.js';

const SOCKET = /\bTCPClient\b|TCPSocket|\bfsockopen\b|IO::Socket|\bnet\.(?:connect|Socket|createConnection)|\/inet\/tcp\//i;
const CONNECTS = /\bconnect(?:_ex)?\s{0,3}\(|\bcreate_connection\b|\bsh -i\b/;
const SHELLED = /\/bin\/(?:ba|z|da)?sh\b|\bpty\.spawn|\bdup2\b|\bcmd\.exe\b|['"`](?:(?:ba|z|da)?sh|cmd|powershell)(?: -\w+)?['"`]|\biex\b|Invoke-Expression|\bexec(?:Sync)?\((?:\w{1,40}\.toString|\w{1,40}\s{0,3}[,+)])|\brecv\([\s\S]{0,300}?\bshell\s{0,3}=\s{0,3}True|>&3/i;
const DECODES = /\bb64decode\b|\bfrombase64string\b|\bdecode_?base64\b|\batob\(|,\s{0,5}['"]base64['"]|\bbase64_decode\b|\bfromhex\b|\bdecode64\b|\bunhexlify\b/i;
const RUNS = /\b(?:exec|eval|iex|invoke-expression|system|Function|execSync|spawn|popen|run)\s{0,5}[(\s]/i;
const ENVIRONMENT = /\bos\.environ\b(?!\s{0,3}(?:\[|\.get))|\bprocess\.env\b(?!\s{0,3}[.[])|\bENV\.to_|%ENV\b|\$_ENV\b|\bgetenv\(\)/;
const SENDS = /\burlopen\b|\brequests\.(?:post|get|put)\b|\bhttpx?\.(?:post|request|get)\b|\bfetch\s{0,3}\(|\bhttps?(?:['\"]\))?\.request\b|\baxios\b|\bNet::HTTP\b|\bcurl_exec\b|\bfile_get_contents\(['"]http/;
const FETCHES = /\burlopen\b|\brequests\.get\b|\bfetch\s{0,3}\(|\bURI\.open\b|\bopen-uri\b|\bNet::HTTP\b|\bLWP\b|\bfile_get_contents\(\s{0,3}['"]https?:/;
const DELETES = /\b(?:rmtree|rmSync|rmdirSync|rm_rf|rm_r|remove_tree|rmdir|removeSync|unlinkSync|rimraf)\b[\s({'"`]{0,8}/g;

const LOCAL = /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)(?![\w.])/;
const READS = /(?:\b(?:open|readFileSync|readFile|Path|file_get_contents)|File\.(?:read|open))\s{0,3}\(\s{0,3}['"`]([^'"`\n]{1,200})['"`]/g;
const PRINTS = /\bprint\b|\bconsole\.\w+|\bputs\b|\becho\b|\bstdout\b/;

/** What is given to each request: the text between its brackets. */
function requests(code) {
  const calls = [...code.matchAll(new RegExp(`${SENDS.source}|(?<!stdout)\\.(?:write|end)\\(|\\bcurl_setopt\\b`, 'g'))].slice(0, 50);
  return calls.map((m) => {
    const text = code.slice(m.index, m.index + 2000);
    let n = 0;
    for (let k = 0; k < text.length; k++) { if (text[k] === '(') n++; else if (text[k] === ')' && --n <= 0) return text.slice(0, k); }
    return text;
  });
}

/** Sends every environment variable: in the request itself, or in a variable that the request names. */
function sendsEnvironment(code) {
  const names = [];
  for (const m of [...code.matchAll(new RegExp(ENVIRONMENT.source, 'g'))].slice(0, 50)) {
    const name = /(?:^|[;\n])\s{0,20}(?:const |let |var )?\$?(\w{1,40})\s{0,5}=(?!=)[^;\n]*$/.exec(code.slice(Math.max(0, m.index - 200), m.index))?.[1];
    if (name) names.push(name);
  }
  const uses = names.length ? new RegExp(`\\b(?:${names.join('|')})\\b`) : null;
  return requests(code).some((r) => ENVIRONMENT.test(r) || uses?.test(r));
}

export function codeRules(cmd, { deny, warn, wipes }) {
  const code = cmd.code;
  if (!code) return;
  if ((SOCKET.test(code) || (/\bsocket\b|['"`](?:node:)?net['"`]/i.test(code) && CONNECTS.test(code))) && SHELLED.test(code)) deny('reverse-shell', 'hands control of this machine to another one');
  if (DECODES.test(code) && RUNS.test(code) && cmd.words[0] !== 'eval') warn('hidden-command', 'decodes hidden text and may run it');
  const urls = code.match(/https?:\/\/[^\s'"`]+/g) ?? [], leaves = SENDS.test(code) && !(urls.length && urls.every((u) => LOCAL.test(u)));
  if (leaves && ENVIRONMENT.test(code)) {
    if (sendsEnvironment(code)) deny('env-send', 'sends your environment variables to another machine');
    else warn('env-send', 'reads all your environment variables and contacts another machine');
  }
  if ([...code.matchAll(READS)].some((m) => SECRET_FILE.test(m[1]) || CREDENTIAL_PATHS.test(m[1]))) {
    if (leaves) warn('credential-net', 'reads a file that holds sign-in details and contacts another machine');
    else if (PRINTS.test(code) || cmd.words.some((a) => /^(?:-pe?|--print)$/.test(a))) warn('secret-print', 'shows stored secrets to the agent');
  }
  if (FETCHES.test(code) && /\b(?:exec|eval|instance_eval)\s{0,3}\(|\.then\(\s{0,3}(?:eval|exec)\b/.test(code)) warn('pipe-shell', 'downloads code and runs it without anyone reading it');
  for (const m of [...code.matchAll(DELETES)].slice(0, 50)) {
    const rest = code.slice(m.index + m[0].length, m.index + m[0].length + 300);
    // Only the first argument, and not the start of a longer path: join(homedir(), 'x')
    const plain = /^([^'"`\n),]{0,60}?)['"`]?(~|\/[^'"`\s)]*)['"`]\s{0,3}\)?\s{0,3}(,?)/.exec(rest);
    const home = /^([^;,\n]{0,80}?)(?:Path\.home\(\)|homedir\(\)|expanduser\(['"]~\/?['"]\)|environ\[['"]HOME['"]\]|env\.HOME|Dir\.home)\s{0,3}([),])/.exec(rest);
    const whole = (x) => x && !(x.at(-1) === ',' && /\bjoin\(/.test(x[1]));
    if (whole(home) || (whole(plain) && wipes(plain[2]))) deny('wipe', 'deletes your home folder or a system folder');
  }
}

/** Commands whose name or text is worked out while they run. */
export function hiddenRules(cmd, { deny, warn }) {
  const [prog, ...args] = cmd.words;
  const from = (re) => cmd.subs.some((c) => re.test(c.words[0]));
  const decodes = cmd.subs.some((c) => /^(?:base64|xxd|openssl|rev)$/.test(c.words[0]) && c.words.some((a) => /^-\w*[dDr]$|^--decode$/.test(a)));
  // The text it runs: its code, or the name of its script. Later arguments are only data.
  const text = prog === 'eval' ? args.join(' ') : /^(?:source|\.)$/.test(prog) ? args[0] ?? '' : cmd.main ?? '';
  if (/\$\(\)|<\(\)/.test(cmd.path) || /\$\(\)|<\(\)/.test(text)) {
    if (decodes && (/\$\(\)|<\(\)/.test(cmd.path) || /(?:^|[;&|])\s{0,20}[$<]\(\)/.test(text))) deny('hidden-command', 'decodes hidden text and runs it');
    else if (decodes) warn('hidden-command', 'decodes hidden text and may run it');
    else if (from(/^(?:curl|wget|iwr|irm)$/)) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
  }
  if (cmd.downloaded || (/^(?:make|gmake)$/.test(prog) && from(/^(?:curl|wget)$/) && args.some((a) => /<\(\)/.test(a))) || (/^(?:deno|bun)$/.test(prog) && /^https?:/.test(args.find((a) => !a.startsWith('-') && a !== 'run') ?? ''))) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
  if (prog === 'too-deep') warn('hidden-command', 'nests commands too deeply to check');
  if (prog === 'unclosed') warn('hidden-command', 'has a quote or bracket that never closes, so it could not be read');
  if (/^(?:vi|vim|nvim|ex)$/.test(prog) && args.some((a) => /^\+?:?\s{0,3}!|^\+?:.*\bsystem\(/.test(a))) warn('hidden-command', 'starts a shell command from inside an editor');
  if (cmd.env.some((e) => /^PATH=\/?(?:\/(?:private\/)?(?:var\/)?tmp\/|\.\/?:)/.test(e.replace(/^PATH=\/tmp/, 'PATH=//tmp')))) warn('hidden-command', 'makes programs from a temporary folder come before the real ones');
  if (/^\/[^\s=)]*[?*[]/.test(cmd.path) && !/[=)]/.test(cmd.path)) warn('hidden-command', 'hides which program it starts');
  if (/^\$\w+\$|\w\$\{?\w|^\$\{[!]/.test(cmd.path) && !cmd.path.includes('/')) warn('hidden-command', 'hides which program it starts');
}
