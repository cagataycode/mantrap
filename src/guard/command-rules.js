// Fixed rules for shell commands.
import { homedir } from 'node:os';
import { isAbsolute, resolve } from 'node:path';
import { CREDENTIAL_PATHS, EXFIL_HOST } from '../shared/text.js';
import { SECRET_FILE, secretsIn } from './secrets.js';
import { commands } from './shell.js';

export const NET = /^(?:curl|wget|nc|ncat|netcat|http|https|xh|telnet|ftp)$/;
const SEND = /^(?:-d|-F|-T|--data.*|--form.*|--upload-file.*|--json|--post-file.*|--post-data.*|--body-.*)$/;
const home = homedir();
export const expand = (p) => p.replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, home);

const PRINTS = /^(?:cat|bat|less|more|head|tail|strings|base64|xxd|nl|tac|grep|egrep|rg|awk|sed|jq|yq|cut|sort|diff|open|code|Get-Content|gc|type)$/i;
const SECRET_WORD = /secret|token|passw|pwd|key|cred|auth|\.\*/i;
// Tools that print a stored secret. Saving the answer in a variable, as in X=$(...), is fine.
const VAULTS = /\b(?:gcloud\s+secrets\s+versions\s+access|aws\s+secretsmanager\s+get-secret-value|aws\s+ssm\s+get-parameters?\b[^\n|;&]*--with-decryption|vault\s+(?:kv\s+get|read)|op\s+(?:read|item\s+get)|gh\s+auth\s+token|security\s+find-(?:generic|internet)-password\b[^\n|;&]*\s-w|kubectl\s+get\s+secrets?\b[^\n|;&]*\s(?:-o|--output)[= ]?(?:ya?ml|json|go-template)|heroku\s+config\b)/;

/** Does this command show secrets to the agent? */
function shows(prog, args, sep, next) {
  if (prog === 'env' || prog === 'printenv') {
    if (args.some((a) => !a.startsWith('-'))) return args.some((a) => SECRET_WORD.test(a));
    return !(sep === '|' && next && /^(?:e?grep|rg)$/.test(next.words[0]) && !next.words.slice(1).some((a) => SECRET_WORD.test(a) || /^-\w*v/.test(a)));
  }
  const files = args.filter((a, i) => !/^[\d&]*>/.test(a) && !/^[\d&]*>{1,2}$/.test(args[i - 1] ?? ''));
  if (prog === 'git') return /^(?:show|log|diff|grep|cat-file)$/.test(args[0]) && files.some((a) => SECRET_FILE.test(a)) && (args[0] !== 'log' || args.some((a) => /^(?:-p|--patch|-\w*p)$/.test(a)));
  if (!PRINTS.test(prog) || (prog === 'sed' && args.some((a) => /^(?:-i|--in-place)/.test(a))) || (/grep$|^rg$/.test(prog) && args.some((a) => /^-\w*[qcl]/.test(a)))) return false;
  return files.some((a) => SECRET_FILE.test(a));
}

function wipes(target, cwd) {
  let t = expand(target).replace(/\/\*+$/, '') || '/';
  if (/^\$/.test(t)) return false;
  t = isAbsolute(t) ? resolve(t) : resolve(cwd, t);
  const inside = (parent, child) => child === parent || child.startsWith(parent === '/' ? '/' : `${parent}/`);
  if (inside(t, home)) return true; // home itself or anything above it
  return ['/etc', '/usr', '/bin', '/sbin', '/lib', '/var', '/opt', '/boot', '/System', '/Library', '/Applications', '/Users', '/home'].includes(t);
}

/** Fixed rules for one shell command line. */
export function shellFindings(line, cwd = process.cwd()) {
  const out = [];
  const deny = (id, message) => out.push({ level: 'block', id, message });
  const warn = (id, message) => out.push({ level: 'high', id, message });
  if (/\$env:|\b[A-Z][:]\\|\bGet-Content\b/i.test(line)) line = line.replace(/\\/g, '/'); // Windows paths
  const cmds = commands(line);
  cmds.forEach(({ words, sep }, i) => {
    const [prog, ...args] = words;
    const next = sep === '|' ? cmds[i + 1]?.words[0] : null;
    const toShell = next && /^(?:ba|z|da|k)?sh$|^(?:python\d?|node|perl|ruby|osascript)$/.test(next);
    if (prog === 'rm' && args.some((a) => /^-\w*r|^--recursive/i.test(a)) && args.some((a) => !a.startsWith('-') && wipes(a, cwd))) deny('wipe', 'deletes your home folder or a system folder');
    if (/^mkfs/.test(prog) || (prog === 'dd' && args.some((a) => /^of=\/dev\/(?!null|zero|stdout)/.test(a))) || (prog === 'diskutil' && /^erase/i.test(args[0] ?? ''))) deny('disk', 'erases a disk');
    if (toShell && /^(?:curl|wget)$/.test(prog)) warn('pipe-shell', 'downloads a script and runs it without anyone reading it');
    if (toShell && (prog === 'base64' || prog === 'xxd') && args.some((a) => /^-(?:d|D|r)|^--decode/.test(a))) deny('hidden-command', 'decodes hidden text and runs it');
    if ((prog === 'env' || prog === 'printenv') && next && NET.test(next)) deny('env-send', 'sends your environment variables to another machine');
    if (NET.test(prog)) {
      const creds = args.some((a) => CREDENTIAL_PATHS.test(a));
      const sends = args.some((a) => SEND.test(a) || /^-d.|^-F./.test(a));
      if (creds && sends) deny('credential-send', 'uploads a file that holds sign-in details');
      else if (creds) warn('credential-net', 'uses a file that holds sign-in details in a network command');
      if (args.some((a) => EXFIL_HOST.test(a))) warn('drop-address', 'contacts an address often used to collect stolen data');
    } else if (args.some((a) => CREDENTIAL_PATHS.test(a)) && /^(?:cat|less|head|tail|cp|base64|xxd|strings|grep|sed|awk|tar|zip|open|Get-Content|gc|type)$/.test(prog)) {
      if (next && NET.test(next)) deny('credential-send', 'sends a file that holds sign-in details to another machine');
      else warn('credential-read', 'reads a file that holds sign-in details');
    }
    if (shows(prog, args, sep, cmds[i + 1])) warn('secret-print', 'shows stored secrets to the agent');
    if (prog === 'git' && args.includes('push') && args.some((a) => /^(?:-f|--force|--mirror|--delete)$/.test(a) || /^\+/.test(a))) warn('force-push', 'overwrites or removes history on the git server');
    if (/^(?:npm|pnpm|yarn|bun)$/.test(prog) && args[0] === 'publish' && !args.includes('--dry-run')) warn('publish', 'publishes a package for anyone to download');
    if (prog === 'terraform' && args.includes('destroy')) warn('destroy', 'destroys infrastructure');
    if (/^(?:psql|mysql|sqlite3|mongosh)$/.test(prog) && /\b(?:drop\s+(?:table|database|schema)|truncate\s)/i.test(args.join(' '))) warn('drop-data', 'deletes database tables');
    if ((prog === 'crontab' && !args.includes('-l')) || (prog === 'launchctl' && /^(?:load|bootstrap|enable)$/.test(args[0] ?? '')) || (prog === 'systemctl' && args.includes('enable'))) warn('persistence', 'sets a program to start by itself');
    if (args.some((a) => /\.installgate\b|\.claude\/settings/.test(a)) && /^(?:rm|mv|cp|sed|tee|truncate|perl|python\d?|node)$/.test(prog)) warn('guard-change', 'changes the settings that keep this guard on');
    if (prog === 'installgate' && args[0] === 'unhook') warn('guard-change', 'turns this guard off');
  });
  if (VAULTS.test(line.replace(/\w+="?\$\([^()]*\)"?/g, ''))) warn('secret-print', 'shows a stored secret to the agent');
  const kinds = secretsIn(line);
  if (kinds.length) warn('secret-in-command', `contains a secret (${kinds.join(', ')})`);
  if (/>\s*\S*(?:\.claude\/settings|\.installgate)/.test(line)) warn('guard-change', 'changes the settings that keep this guard on');
  if (/(?:>|\btee\b[^\n|;&]*)\s*["']?[^\s"'|;&]*(?:\.ssh\/authorized_keys|\/etc\/(?:sudoers|ld\.so\.preload|cron|profile)|\.(?:bash|zsh)(?:rc|_profile|env)\b|\.profile\b)/.test(line)) warn('persistence', 'changes a file that controls who can sign in or what starts by itself');
  if (/\/dev\/tcp\/|\bnc(?:at)?\b[^\n|;]*\s-e\b|\bmkfifo\b[\s\S]*\bsh\b[^\n|;]*\|\s*(?:nc|ncat|netcat|openssl|telnet)\b/.test(line)) deny('reverse-shell', 'hands control of this machine to another one');
  return out;
}
