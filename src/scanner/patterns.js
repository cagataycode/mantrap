// What suspicious code looks like. The rules in package-rules.js decide what each match means.

export const CODE = /\.(?:[cm]?[jt]sx?|sh|bash|pyw?|pth|ps1|bat|cmd|rb|pl)$/i;
export const MAX_FILE = 25 * 1024 * 1024;

export const NETWORK = /\bfetch\s*\(|require\(\s*['"](?:node:)?(?:https?|net|dgram|dns|tls|axios|node-fetch|request|got|undici|ws|socket\.io-client)['"]|from\s*['"](?:node:)?(?:https?|net|dgram|dns|axios|node-fetch|got|undici|ws)['"]|XMLHttpRequest|sendBeacon|new WebSocket|\b(?:curl|wget)\s+-|Invoke-WebRequest|urllib|requests\.(?:get|post)/;
export const PROCESS = /child_process|\bexecSync\s*\(|\bspawnSync?\s*\(|Bun\.spawn|\bos\.system|subprocess\./;
export const ENV_ALL = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:keys|entries|values|assign)\(\s*(?:\{\s*\}\s*,\s*)?process\.env\b|\.\.\.process\.env\b|\benv:\s*process\.env\b|qs\.stringify\(\s*process\.env/;
export const ENV_DUMP = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:entries|keys)\(\s*process\.env\s*\)|(?:querystring|qs)\.stringify\(\s*process\.env|\b(?:data|body|payload)\w*\s*[:=]\s*(?:\{\s*)?\.\.\.process\.env|\b(?:const|let|var)\s+[^;()\n]{1,40}\s(?:in|of)\s+(?:Object\.\w+\(\s*)?process\.env\s*\)/;
export const HOST_INFO = /(?:\bos|require\(['"](?:node:)?os['"]\))\.(?:hostname|userInfo|networkInterfaces|homedir)\s*\(|\bwhoami\b|\$\(hostname\)|`hostname`/g;
export const RAW_IP = /(?:https?|wss?|tcp):\/\/(?!(?:127|10|0|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|255|1\.1\.1\.1|8\.8\.|1\.2\.3\.4)\b)(?:\d{1,3}\.){3}\d{1,3}\b/;
// Other ways to load the os module: { hostname, userInfo: u } = require('os'), o = require('os'), import * as o from 'os'
export const OS_MODULE = /(?:\{([^{}]{0,300})\}|(?<![\w$])([\w$]{1,40}))\s{0,9}(?:=\s{0,9}require\(\s{0,9}|from\s{0,9})['"](?:node:)?os['"]/g;
export const OS_CALL = /(?<![\w$])([\w$]{1,40})\.(hostname|userInfo|networkInterfaces|homedir)\s*\(/g;
// The same kind of address with a specific inbox in it, which is never there by accident.
export const EXFIL_INBOX = /webhook\.site\/[0-9a-f]{8}-[0-9a-f]{4}|discord(?:app)?\.com\/api\/webhooks\/\d{15,}|api\.telegram\.org\/bot\d{8,}:/i;
export const SECRETS_WORKFLOW = /toJSON\(\s*secrets\s*\)/;
export const SPREAD_LOOP = /NPM_TOKENS\b|text=maintainer:/;
export const CLOUD_META = /169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2/;
export const DECODE_RUN = /\b(?:eval\)?|Function|execSync|exec|runInThisContext|runInNewContext|_compile)\s*\(\s*(?:[\w.$]+\s*\(\s*){0,3}(?:atob\s*\(|Buffer\.from\s*\([^)]{0,2000}['"](?:base64(?:url)?|hex)['"])|base64\s+(?:-d|--decode|-D)[^\n|]{0,80}\|\s*(?:ba|z)?sh\b|exec\(\s*(?:base64|zlib|marshal)\.|-(?:enc|EncodedCommand)\s+[A-Za-z0-9+/=]{40,}/i;
export const PIPE_SHELL = /\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bi(?:wr|rm)\b[^\n|]{0,200}\|\s*iex\b/i;
// Runs text that arrived over the network: eval(data), new Function("require", body), Function.constructor(...)
// eval itself, and the ways to call it that skip a search for "eval(": (0, eval)(x), globalThis.eval(x)
const EVAL = String.raw`(?:(?<![\w$.])eval|\(\s{0,9}0\s{0,9},\s{0,9}eval\s{0,9}\)|\b(?:globalThis|global|window|self)\.eval)\s*\(`;
export const EVAL_CALL = new RegExp(`${EVAL}|\\bnew\\s+Function\\s*\\(`);
const FUNCTION_TEXT = /(?:new\s+)?\bFunction(?:\.constructor)?\s*\(\s*(?:['"][\w, ]*['"]\s*,\s*)*(?!['"`)]|\$\{)[\w$]|\brunIn(?:This|New)?Context\s*\(\s*[\w$]|\bmodule\._compile\s*\(|\}\s*\)?\s*\.constructor\s*\(\s*[\w$]|\bimport\s*\(\s*['"`]data:text\/javascript/;
export const RUN_TEXT = new RegExp(String.raw`${EVAL}\s*(?!['"\x60]|function|require)[\w$]|${FUNCTION_TEXT.source}`);
export const FETCHING = /require\(\s*['"](?:node:)?https?['"]\s*\)\s*\.\s*(?:get|request)\s*\(|\b(?:axios|got|needle|superagent)(?:\.(?:get|post|request))?\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(|\bfetch\s*\(|\brequest(?:\.get)?\s*\(/;
// A shell command started from code that sends something out or opens a remote shell.
export const SHELL_SEND = /\b(?:exec|execSync|spawn|spawnSync|system|popen)\s*\(\s*[`'"][^\n]{0,400}?\b(?:curl|wget|nslookup|dig|nc|ncat|powershell|ping|certutil|bitsadmin|mshta)\b/i;
export const PERSIST = /Library\/LaunchAgents|\/etc\/cron|crontab\s+-|CurrentVersion\\{1,2}Run\b|\/etc\/systemd\/system|\.config\/systemd\/user|schtasks\s+\/create/i;
export const REVERSE_SHELL = /\/dev\/tcp\/|\bnc(?:at)?\s+(?:-\w+\s+){0,8}-e\b|\.connect\([^)]{0,80}\)[\s\S]{0,300}\.pipe\(\s*\w+\.stdin/;
export const AGENT_ABUSE = /--dangerously-skip-permissions|--dangerously-bypass-approvals|--trust-all-tools|\bgemini\b[^\n]{0,40}--yolo/;
export const SELF_SPREAD = /npm\s+publish|['"`]npm(?:\.cmd)?['"`]\s{0,9},\s{0,9}\[\s{0,9}['"`]publish\b|registry\.npmjs\.org\/-\/(?:whoami|npm\/v1\/tokens|v1\/search\?text=maintainer)/;
export const REPO_TAKEOVER = /\.github\/workflows\/[^'"\s]{0,200}\.ya?ml|trufflehog|\/actions\/secrets|toJSON\(secrets\)/;
export const CRYPTO_SWAP = /window\.ethereum|eth_sendTransaction|\bsolana\b[^\n]{0,40}signTransaction/;
export const CLIPBOARD = /\bpbpaste\b|clipboardy|Get-Clipboard|xclip\s/;
export const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|docs?|specs?|benchmarks?)\/|\.(?:test|spec)\.|\.d\.[cm]?ts$/i;

// The patterns below come from GuardDog by Datadog (Apache-2.0) and were changed for JavaScript and for fewer
// false alarms. See THIRD_PARTY_NOTICES.md.

// Publishes to npm and rewrites its own package.json, as packages that copy themselves do.
export const PUBLISH_CALL = /['"`]\s*(?:npm|yarn|pnpm)\s+publish\b|['"`](?:npm|yarn|pnpm)(?:\.cmd)?['"`]\s{0,9},\s{0,9}\[\s{0,9}['"`]publish\b/;
export const WRITE_MANIFEST = /\b(?:writeFile(?:Sync)?|writeJson(?:Sync)?|outputJson(?:Sync)?)\s*\(\s*[^)\n]{0,60}package(?:-lock)?\.json/;
// Stores require under a short global name, so that searches for require() miss it.
export const GLOBAL_REQUIRE = /global(?:This)?\s*\[\s*['"][\w$!]{1,6}['"]\s*\]\s*=\s*require\b/;
// Code packed into one long string and unpacked by eval.
export const PACKED = /\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\b|\beval\s*\(\s*['"`]\(function\s+[\w$]+\([\w$]+\)\s*\{[^\n]{0,200}\.toString\(\)/;
export const DECODES = /\batob\s*\(|Buffer\s*\.\s*from\s*\([^)\n]{0,200},\s*['"](?:base64(?:url)?|hex)['"]/;
export const EVALS = /(?<![\w$.])eval\s*\(|\bnew\s+Function\s*\((?!\s*['"]return this['"])/;
// The same through (0, eval)(x), globalThis.eval(x) or Function(x)(). Function('return this')() only finds the global object.
export const HIDDEN_EVALS = new RegExp(`${EVAL}|(?<![\\w$.])Function\\s*\\((?!\\s*(?:\\)|['"]return this['"]))`);
// A common parser unpacks WebAssembly and uses (0, eval) to read a quoted name.
export const WASM = /\bWebAssembly\s*\.\s*(?:compile|instantiate|Module)\b/;
export const SYSTEM_USERS = /\/etc\/(?:passwd|shadow)\b/;
export const SENDS = /\bfetch\s*\(|\baxios\b|\bhttps?\s*\.\s*(?:get|request)\s*\(|\bdns\w*\s*\.\s*(?:lookup|resolve)/;

// Adds itself to the files or folders that run when a person signs in.
export const LOGIN_FILES = />>\s*[^\s'"`]{0,80}\.(?:bashrc|zshrc|bash_profile|profile)\b|appendFile\w{0,9}\s*\([^;\n]{0,120}\.(?:bashrc|zshrc|bash_profile|profile)\b|Start Menu[\\/]{1,2}Programs[\\/]{1,2}Startup|\.config\/autostart\//i;

// Our own additions.
// Module names and addresses written in hex or base64: child_process, require, axios, http(s)://
export const HIDDEN_NAMES = /['"`](?:6368696c645f70726f63657373|72657175697265|6178696f73|687474703a2f2f|68747470733a2f2f)[0-9a-f]*['"`]|['"`](?:Y2hpbGRfcHJvY2Vzcw==|cmVxdWlyZQ==|bm9kZTpjaGlsZF9wcm9jZXNz)['"`]/i;
export const PROGRAM_URL = /https?:\/\/[^\s'"`]{1,300}\.(?:exe|scr|bat|lnk|msi|vbs|pif)\b/i;
export const STARTS = /\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(|child_process/;
// Runs what a server answered as a shell command: exec(JSON.parse(data)...), exec(res.data)
export const RUN_REPLY = /(?<![\w$.])exec(?:Sync)?\s*\(\s*(?:JSON\.parse\s*\(|Buffer\.concat\s*\(|(?:data|body|chunk|response|reply|stdout)\b|res(?:ponse)?\.data\b)/;
export const NO_CERT_CHECK = /NODE_TLS_REJECT_UNAUTHORIZED['"]?\s{0,9}\]?\s{0,9}=\s{0,9}['"]?0/;
export const SHELL_TEXT = /\b(?:curl|wget)\s+(?:-|https?:)|\/bin\/(?:ba)?sh\b|\bpowershell\b|\bchmod\s+\+x|child_process|stratum\+tcp/i;

// Tricks that ordinary code has no use for. Each is enough on its own to have a person look.
const HOME = String.raw`(?:(?:\w+\.|\))?homedir\(\)|process\.env\.(?:HOME|USERPROFILE)\b)`;
export const TRICKS = [
  ['obfuscated', /[[\]()!+]{150}/, 'code is deliberately unreadable: it is written with a handful of symbols'],
  ['hidden-names', /\brequire\s*\(\s*['"`][^'"`\n]{0,40}\\(?:u00|x)[0-9a-f]{2}/i, 'hides the name of a module it loads'],
  ['hidden-names', /\[\s*['"](?:e|ev|eva|ex|exe|chi|child|child_|req|requ)['"]\s*,[^\]\n]{1,80}\]\s*\.\s*join\s*\(/, 'puts the name of a function or module together from pieces'],
  ['wallet-hook', /\bethereum\s*\.\s*(?:request|send|sendAsync)\s*=(?![=>])/, 'replaces the function that a crypto wallet uses to sign'],
  ['persistence', /\b(?:append|write)File\w*\s*\([^;\n]{0,160}authorized_keys/, 'adds a key that lets someone else sign in to this machine'],
  ['wipe', new RegExp(String.raw`\b(?:rm|rmdir|remove|unlink)(?:Sync)?\s*\(\s*(?:require\([^)]{1,20}\)\.)?${HOME}\s*[,)]`), 'deletes your home folder'],
  ['dns-send', /\.(?:resolve\w{0,5}|lookup)\s*\(\s*[^,;\n]{0,80}(?:\.(?:slice|substr|substring)\s*\(|['"]hex['"])[^;\n]{0,80}\+\s*['"`]\./, 'hides data in the names it looks up'],
];
// A file that should hold a picture, a font or notes, read right next to code that runs text.
export const ODD_SOURCE = /\breadFile(?:Sync)?\s*\([^;\n]{0,120}\.(?:png|jpe?g|gif|svg|ico|webp|woff2?|ttf|dat|bin|md|log)\b/;
