// What suspicious code looks like. The rules in package-rules.js decide what each match means.

export const CODE = /\.(?:[cm]?[jt]sx?|sh|bash|py|ps1|bat|cmd|rb|pl)$/i;
export const MAX_FILE = 25 * 1024 * 1024;

export const NETWORK = /\bfetch\s*\(|require\(\s*['"](?:node:)?(?:https?|net|dgram|dns|tls|axios|node-fetch|request|got|undici|ws|socket\.io-client)['"]|from\s*['"](?:node:)?(?:https?|net|dgram|dns|axios|node-fetch|got|undici|ws)['"]|XMLHttpRequest|sendBeacon|new WebSocket|\b(?:curl|wget)\s+-|Invoke-WebRequest|urllib|requests\.(?:get|post)/;
export const PROCESS = /child_process|\bexecSync\s*\(|\bspawnSync?\s*\(|Bun\.spawn|\bos\.system|subprocess\./;
export const ENV_ALL = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:keys|entries|values|assign)\(\s*(?:\{\s*\}\s*,\s*)?process\.env\b|\.\.\.process\.env\b|\benv:\s*process\.env\b|qs\.stringify\(\s*process\.env/;
export const ENV_DUMP = /JSON\.stringify\(\s*(?:\w+\.)?process\.env\s*[,)]|Object\.(?:entries|keys)\(\s*process\.env\s*\)|(?:querystring|qs)\.stringify\(\s*process\.env|\b(?:data|body|payload)\w*\s*[:=]\s*(?:\{\s*)?\.\.\.process\.env/;
export const HOST_INFO = /os\.(?:hostname|userInfo|networkInterfaces|homedir)\s*\(|\bwhoami\b|\$\(hostname\)|`hostname`/g;
export const RAW_IP = /(?:https?|wss?|tcp):\/\/(?!(?:127|10|0|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|255|1\.1\.1\.1|8\.8\.|1\.2\.3\.4)\b)(?:\d{1,3}\.){3}\d{1,3}\b/;
// The same kind of address with a specific inbox in it, which is never there by accident.
export const EXFIL_INBOX = /webhook\.site\/[0-9a-f]{8}-[0-9a-f]{4}|discord(?:app)?\.com\/api\/webhooks\/\d{15,}|api\.telegram\.org\/bot\d{8,}:/i;
export const SECRETS_WORKFLOW = /toJSON\(\s*secrets\s*\)/;
export const SPREAD_LOOP = /NPM_TOKENS\b|text=maintainer:/;
export const CLOUD_META = /169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2/;
export const DECODE_RUN = /\b(?:eval|Function|execSync|exec|runInThisContext|runInNewContext|_compile)\s*\(\s*(?:[\w.$]+\s*\(\s*){0,3}(?:atob\s*\(|Buffer\.from\s*\([^)]{0,2000}['"](?:base64|hex)['"])|base64\s+(?:-d|--decode|-D)[^\n|]{0,80}\|\s*(?:ba|z)?sh\b|exec\(\s*(?:base64|zlib|marshal)\.|-(?:enc|EncodedCommand)\s+[A-Za-z0-9+/=]{40,}/i;
export const PIPE_SHELL = /\b(?:curl|wget)\b[^\n|;&]{0,300}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b|\bi(?:wr|rm)\b[^\n|]{0,200}\|\s*iex\b/i;
// Runs text that arrived over the network: eval(data), new Function("require", body), Function.constructor(...)
export const RUN_TEXT = /(?<![\w$.])eval\s*\(\s*(?!['"`]|function|require)[\w$]|(?:new\s+)?\bFunction(?:\.constructor)?\s*\(\s*(?:['"][\w, ]*['"]\s*,\s*)*(?!['"`)])[\w$]|\brunIn(?:This|New)?Context\s*\(\s*[\w$]|\bmodule\._compile\s*\(/;
export const FETCHING = /require\(\s*['"](?:node:)?https?['"]\s*\)\s*\.\s*(?:get|request)\s*\(|\b(?:axios|got|needle|superagent)(?:\.(?:get|post|request))?\s*\(|\bhttps?\s*\.\s*(?:get|request)\s*\(|\bfetch\s*\(|\brequest(?:\.get)?\s*\(/;
// A shell command started from code that sends something out or opens a remote shell.
export const SHELL_SEND = /\b(?:exec|execSync|spawn|spawnSync|system|popen)\s*\(\s*[`'"][^\n]{0,400}?\b(?:curl|wget|nslookup|dig|nc|ncat|powershell|ping|certutil|bitsadmin|mshta)\b/i;
export const PERSIST = /Library\/LaunchAgents|\/etc\/cron|crontab\s+-|CurrentVersion\\{1,2}Run\b|\/etc\/systemd\/system|\.config\/systemd\/user|schtasks\s+\/create/i;
export const REVERSE_SHELL = /\/dev\/tcp\/|\bnc(?:at)?\s+(?:-\w+\s+)*-e\b|\.connect\([^)]{0,80}\)[\s\S]{0,300}\.pipe\(\s*\w+\.stdin/;
export const AGENT_ABUSE = /--dangerously-skip-permissions|--dangerously-bypass-approvals|--trust-all-tools|\bgemini\b[^\n]{0,40}--yolo/;
export const SELF_SPREAD = /npm\s+publish|registry\.npmjs\.org\/-\/(?:whoami|npm\/v1\/tokens|v1\/search\?text=maintainer)/;
export const REPO_TAKEOVER = /\.github\/workflows\/[^'"\s]*\.ya?ml|trufflehog|\/actions\/secrets|toJSON\(secrets\)/;
export const CRYPTO_SWAP = /window\.ethereum|eth_sendTransaction|\bsolana\b[^\n]{0,40}signTransaction/;
export const CLIPBOARD = /\bpbpaste\b|clipboardy|Get-Clipboard|xclip\s/;
export const TEST_FILE = /(?:^|\/)(?:tests?|__tests__|fixtures?|examples?|docs?|specs?|benchmarks?)\/|\.(?:test|spec)\.|\.d\.[cm]?ts$/i;
