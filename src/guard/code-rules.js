// Code given on the command line, such as python -c or a script piped to node, and commands that are hidden.
const SOCKET = /\bsocket\b|\bTCPClient\b|TCPSocket|\bfsockopen\b|IO::Socket|\bnet\.(?:connect|Socket|createConnection)|\/inet\/tcp\/|require\(['"`](?:node:)?net['"`]\)/i;
const SHELLED = /\/bin\/(?:ba|z|da)?sh\b|\bpty\.spawn|\bdup2\b|\bcmd(?:\.exe)?\b|\biex\b|Invoke-Expression|child_process|>&3/i;
const DECODES = /\bb64decode\b|\bfrombase64string\b|\bdecode_?base64\b|\batob\(|,\s{0,5}['"]base64['"]|\bbase64_decode\b|\bfromhex\b|\bdecode64\b|\bunhexlify\b/i;
const RUNS = /\b(?:exec|eval|iex|invoke-expression|system|Function|execSync|spawn|popen|run)\s{0,5}[(\s]/i;
const ENVIRONMENT = /\bos\.environ\b(?!\s{0,3}(?:\[|\.get))|\bprocess\.env\b(?!\s{0,3}[.[])|\bENV\.to_|%ENV\b|\$_ENV\b|\bgetenv\(\)/;
const SENDS = /\burlopen\b|\brequests\.(?:post|get|put)\b|\bhttpx?\.(?:post|request|get)\b|\bfetch\s{0,3}\(|\bhttps?\.request\b|\baxios\b|\bNet::HTTP\b|\bcurl_exec\b|\bfile_get_contents\(['"]http/;
const DELETES = /\b(?:rmtree|rmSync|rmdirSync|rm_rf|rm_r|remove_tree|rmdir|removeSync|unlinkSync|rimraf)\b[\s({'"`]{0,8}/g;

export function codeRules(cmd, { deny, warn, wipes }) {
  const code = cmd.code;
  if (!code) return;
  if (SOCKET.test(code) && SHELLED.test(code)) deny('reverse-shell', 'hands control of this machine to another one');
  if (DECODES.test(code) && RUNS.test(code) && cmd.words[0] !== 'eval') warn('hidden-command', 'decodes hidden text and may run it');
  if (ENVIRONMENT.test(code) && SENDS.test(code)) deny('env-send', 'sends your environment variables to another machine');
  if (/\burlopen\b|\brequests\.get\b/.test(code) && /\b(?:exec|eval)\s{0,3}\(/.test(code)) warn('pipe-shell', 'downloads code and runs it without anyone reading it');
  for (const m of [...code.matchAll(DELETES)].slice(0, 50)) {
    const rest = code.slice(m.index + m[0].length, m.index + m[0].length + 300);
    const named = /^[^'"`\n)]{0,60}?['"`]?(~|\/[^'"`\s)]*)['"`]/.exec(rest)?.[1] ?? '';
    if (/^[^;\n]{0,80}(?:Path\.home\(\)|homedir\(\)|expanduser\(['"]~\/?['"]\)|environ\[['"]HOME['"]\]|env\.HOME|Dir\.home)\s{0,3}[),]/.test(rest) || (named && wipes(named))) deny('wipe', 'deletes your home folder or a system folder');
  }
}

/** Commands whose name or text is worked out while they run. */
export function hiddenRules(cmd, { deny, warn }) {
  const [prog, ...args] = cmd.words;
  const from = (re) => cmd.subs.some((c) => re.test(c.words[0]));
  const decodes = cmd.subs.some((c) => /^(?:base64|xxd|openssl|rev)$/.test(c.words[0]) && c.words.some((a) => /^-\w*[dDr]$|^--decode$/.test(a)));
  const runsText = /^(?:eval|source|\.)$/.test(prog) || cmd.code !== undefined || /^(?:(?:ba|z|da|k)?sh|python[\d.]*|node|perl|ruby|php)$/.test(prog);
  if (/\$\(\)|<\(\)/.test(cmd.path) || (runsText && /\$\(\)|<\(\)/.test(args.join(' ')))) {
    if (decodes) deny('hidden-command', 'decodes hidden text and runs it');
    else if (from(/^(?:curl|wget|iwr|irm)$/)) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
  }
  if (cmd.downloaded) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
  if (prog === 'too-deep') warn('hidden-command', 'nests commands too deeply to check');
  if (/\/[^\s]*[?*[]/.test(cmd.path) && /^\/[^=)]*$/.test(cmd.path)) warn('hidden-command', 'hides which program it starts');
  if (/^\$\w+\$|\w\$\{?\w|^\$\{[!]/.test(cmd.path) && !cmd.path.includes('/')) warn('hidden-command', 'hides which program it starts');
}
