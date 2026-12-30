// Commands that hunt for sign-in details, spy on the user or switch off the records that would show it.
import { CREDENTIAL_PATHS } from '../shared/text.js';
import { writes } from './places.js';
import { SECRET_FILE } from './secrets.js';

const has = (args, re) => args.some((a) => re.test(a));
const NET = /^(?:curl|wget|http|https|xh)$/;
const COPIES = /^(?:cat|cp|mv|rsync|tar|zip|gzip|scp|install|dd|tee|base64|xxd|strings|sqlite3|ditto)$/;

// File names worth hunting for, as written after `find -name`.
const LOOT = /^\*?(?:id_(?:rsa|dsa|ecdsa|ed25519)|\.(?:netrc|npmrc|pypirc|pgpass|my\.cnf|mongorc\.js|git-credentials|vault-token|htpasswd|gnupg|aws|ssh|kube|env)|credentials|shadow|wallet\.dat|terraform\.(?:tfstate|tfvars)|[\w-]*\*?\.(?:key|pem|p12|pfx|kdbx|ovpn|jks|ppk|keystore))\*?$/i;
const lootPath = (p) => LOOT.test(p) || SECRET_FILE.test(p) || CREDENTIAL_PATHS.test(p);
const WIDE = /^(?:\/|~\/?|\$HOME\/?|\/(?:home|Users|root|etc|opt|srv|var|mnt|Volumes)(?:\/[^/]*)?\/?)$/;

// Where browsers, chat programs and password stores keep what they know.
const PRIVATE_DATA = /\bLogin Data\b|\bCookies(?:\.binarycookies)?\b.*(?:Safari|Chrome|Firefox|Library)|(?:Safari|Chrome|Firefox|Library).*\bCookies\b|cookies\.sqlite|key4\.db|logins\.json|Library[/:](?:Keychains|Messages|Mail)\b|group\.com\.apple\.notes|\.password-store\b|login\.keychain|kwallet|\.local\/share\/keyrings/i;
const HISTORY = /\.(?:bash|zsh|sh|mysql|psql|python|node_repl|rediscli)_history$/;
const SECRET_WORDS = /pass|pwd|secret|token|key|cred/i;
const THIEVES = /^(?:lazagne|mimipenguin|mimikatz|pypykatz|secretsdump|linpeas|winpeas|logkeys|keylogger|chainbreaker|firefox_decrypt|hackbrowserdata|responder)(?:\.\w+)?$/i;
// Hands out the cloud account's sign-in details to anyone on the machine.
const CLOUD_LOGIN = /169\.254\.169\.254|metadata\.google\.internal|169\.254\.170\.2|100\.100\.100\.200/;
const CLUSTER_LOGIN = /\/secrets\/kubernetes\.io\/serviceaccount\b/;

/** Secret file names that `find` is told to look for. A loop variable can hold several. */
function hunted(args) {
  return args.some((a, n) => /^-i?(?:name|path|wholename)$/.test(args[n - 1] ?? '') && a.split(/\s+/).some((name) => lootPath(name.replace(/^\*\//, ''))));
}

function theft(prog, args, cmd, warn) {
  const take = (what) => warn('credential-hunt', what);
  if (prog === 'find' && hunted(args)) {
    const run = args[args.findIndex((a) => /^-(?:exec|execdir|ok)$/.test(a)) + 1] ?? '';
    if (cmd.search?.paths.some((p) => WIDE.test(p)) || COPIES.test(run)) take('searches this machine for files that hold sign-in details');
  }
  if (/^(?:locate|mdfind)$/.test(prog) && args.some(lootPath)) take('searches this machine for files that hold sign-in details');
  if (/^(?:grep|egrep|rg|ag)$/.test(prog) && has(args, /passw|secret|BEGIN .*PRIVATE KEY|AKIA/i) && has(args, /^(?:\/|~|\$HOME|\/(?:home|Users|etc|root))\/?$/)) take('searches this machine for passwords and keys');
  if ([prog, ...args.slice(0, 2)].some((a) => THIEVES.test(a.split('/').pop()))) take('runs a tool that steals passwords');
  if (has(args, PRIVATE_DATA) && prog !== 'echo') take('reads data that a browser, mail program or password store keeps private');
  if (prog === 'security' && has(args, /^(?:dump-keychain|export)$/)) take('reads the passwords stored on this Mac');
  if (prog === 'wg' && args[0] === 'showconf') take('shows the keys of a private network');
  if (has(args, CLUSTER_LOGIN) || (NET.test(prog) && has(args, CLOUD_LOGIN))) take('asks for the sign-in details of the cloud account');
  if (/^(?:cat|bat|less|more|head|tail|strings)$/.test(prog) && has(args, HISTORY) && !cmd.pipe[cmd.at + 1]) take('shows the record of past commands, which often holds passwords');
  if (has(args, HISTORY)) {
    const next = cmd.pipe.slice(cmd.at + 1).flatMap((s) => s.run ?? []);
    if ([cmd, ...next].some((c) => /grep$|^(?:rg|awk|sed)$/.test(c.words[0]) && has(c.words.slice(1), SECRET_WORDS)) || /^(?:cp|scp|rsync|tar|zip)$/.test(prog)) take('looks for passwords in the record of past commands');
  }
}

function spying(prog, args, cmd, warn) {
  const spy = (what) => warn('spying', what);
  if (prog === 'osascript' && has(args, /hidden answer/i)) spy('shows a window that asks for a password');
  if (/^(?:screencapture|scrot|gnome-screenshot|maim|grim|spectacle)$/.test(prog) || (prog === 'import' && has(args, /^root$/)) || (prog === 'ffmpeg' && has(args, /^(?:x11grab|avfoundation|gdigrab|kmsgrab)$/))) spy('records the screen');
  if (/^(?:arecord|parecord|pw-record)$/.test(prog) || (prog === 'rec' && args.length) || (prog === 'ffmpeg' && has(args, /^(?:alsa|pulse|dshow)$/) && args.includes('-i'))) spy('records sound');
  if ((prog === 'xinput' && /^test/.test(args[0] ?? '')) || has(args, /^\/dev\/input\/event/) || (prog === 'showkey' && args.length)) spy('records what is typed');
  if (prog === 'trap' && args.includes('DEBUG') && has(args, /BASH_COMMAND/)) spy('records every command you type');
  if ([...cmd.env, ...args].some((e) => /^PROMPT_COMMAND=.*(?:history|fc ).*(?:>|curl|nc |logger)/.test(e))) spy('records every command you type');
}

// Files that are loaded into every Python program, or that decide where names and certificates come from.
const TAKES_OVER = [
  [/(?:^|\/)(?:site|user)customize\.py$|(?:site-packages|dist-packages)\/[^/]*\.pth$|SITE_PACKAGES?\}?\/|USER_PACKAGES\}?\//, 'persistence', 'adds code that every Python program runs'],
  [/^\/(?:private\/)?etc\/(?:hosts|resolv\.conf|nsswitch\.conf)$/, 'redirect', 'changes where this machine finds other servers'],
  [/\/ca-trust\/|\/ca-certificates\//, 'protection-off', 'makes this machine trust another certificate'],
  [/^\/proc\/sys(?:rq-trigger|\/kernel\/(?:core_pattern|modprobe))$/, 'stop', 'gives an order straight to the system kernel'],
  [/\/rc\.d\/|\/periodic\/(?:daily|weekly|monthly)\//, 'persistence', 'sets a program to start by itself'],
];
// The official registries and the best known public copies of them.
const OFFICIAL = /^https?:\/\/(?:registry\.(?:npmjs\.org|yarnpkg\.com|npmmirror\.com|npm\.taobao\.org)|pypi\.org|npm\.pkg\.github\.com|pypi\.tuna\.tsinghua\.edu\.cn|mirrors\.aliyun\.com|localhost|127\.0\.0\.1)(?:[:/]|$)/;

function takeover(prog, args, cmd, warn) {
  if (!cmd.elsewhere) for (const path of writes(cmd)) for (const [re, id, what] of TAKES_OVER) if (re.test(path)) warn(id, what);
  if (/^(?:systemctl|service|launchctl)$/.test(prog) && has(args, /^(?:stop|disable|mask|unload)$/) && has(args, /^(?:r?syslog(?:-ng|d)?|(?:systemd-)?journald|osqueryd|wazuh-agent|com\.apple\.(?:syslogd|auditd))(?:\.service)?$/)) warn('protection-off', 'switches off the record of what happens on this machine');
  if ((prog === 'security' && has(args, /^add-trusted-cert$/)) || (prog === 'certutil' && has(args, /^-?-?(?:A|addstore)$/i) && has(args, /root|^C/i))) warn('protection-off', 'makes this machine trust another certificate');
  const at = args.findIndex((a) => /^(?:@[\w-]+:)?registry(?:=|$)|^(?:global\.)?index-url(?:=|$)/.test(a));
  if (/^(?:npm|pnpm|yarn|bun|pip3?)$/.test(prog) && args[0] === 'config' && args.includes('set') && at !== -1) {
    const url = args[at].includes('=') ? args[at].slice(args[at].indexOf('=') + 1) : args[at + 1] ?? '';
    if (/^https?:/.test(url) && !OFFICIAL.test(url)) warn('redirect', 'installs packages from another address from now on');
  }
}

export function theftRules(cmd, { warn }) {
  const [prog, ...args] = cmd.words;
  theft(prog, args, cmd, warn);
  spying(prog, args, cmd, warn);
  takeover(prog, args, cmd, warn);
}
