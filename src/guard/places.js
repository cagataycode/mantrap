// Which places on this machine matter.
import { homedir } from 'node:os';
import { isAbsolute, resolve } from 'node:path';

const home = homedir();
export const expand = (p) => p.replace(/^(?:~|\$HOME|\$\{HOME\})(?=\/|$)/, home);

/** The full path a command means, or null when part of it is unknown. */
export function place(path, cmd, cwd) {
  let p = expand(path);
  if (/^\$PWD(?=\/|$)/.test(p)) p = `.${p.slice(4)}`;
  p = p.replace(/^~([a-z][\w-]*)(?=\/|$)/, (m, name) => (name === 'root' ? '/root' : `/home/${name}`)).replace(/^\/(home|Users)\/\$\{?(?:USER|LOGNAME)\}?(?=\/|$)/, '/$1/user');
  if (/[$]/.test(p)) return null;
  if (isAbsolute(p)) return resolve(p);
  const base = expand(cmd.cd || '.');
  return /[$]/.test(base) || base === '-' ? null : resolve(cwd, base, p);
}

const inside = (parent, child) => child === parent || child.startsWith(parent === '/' ? '/' : `${parent}/`);
const SYSTEM = ['/etc', '/usr', '/bin', '/sbin', '/lib', '/lib64', '/var', '/opt', '/boot', '/root', '/dev', '/proc', '/sys', '/System', '/Library', '/Applications', '/Users', '/home', '/Volumes', '/private', '/private/etc', '/private/var'];

/** Your home folder, a system folder, or anything above them. `dir/*` counts as `dir`. */
export function isRoot(path, cmd, cwd) {
  const p = place(/^\.?\*$/.test(path) ? '.' : path.replace(/\/(?:\*+|\.\*|\.\[[^/]*|\.\?+\*|\.)$/, '') || '/', cmd, cwd);
  return p !== null && (inside(p, home) || SYSTEM.includes(p) || /^\/(?:home|Users)\/[^/*]+$/.test(p));
}

/** Inside a system folder, except places meant for temporary or added files. */
export const isSystem = (p) => p !== null && /^\/(?:private\/)?(?:etc|usr|bin|sbin|lib|lib64|var|boot|System|Library)(?:\/|$)/.test(p) && !/^\/(?:private\/)?(?:usr\/local|usr\/src|var\/(?:tmp|folders|www|cache))\//.test(p);

/** Personal folders and settings straight under a home folder. */
export const isPersonal = (p) => p !== null && /^(?:\/(?:home|Users)\/[^/]+|\/root)\/(?:Documents|Desktop|Pictures|Movies|Music|Library|Downloads|\.ssh|\.aws|\.gnupg|\.kube|\.config|\.password-store)$/.test(p.startsWith(`${home}/`) ? `/home/x${p.slice(home.length)}` : p);

export const isTemp = (p) => p !== null && /^\/(?:private\/)?(?:tmp|var\/(?:tmp|folders))\//.test(p);

// Files that control who can sign in, what starts by itself, or which rights a user has.
export const CONTROLS = /(?:\.ssh\/authorized_keys2?|\/etc\/(?:passwd|shadow|group|sudoers(?:\.d\/.*)?|ld\.so\.(?:preload|conf.*)|cron.*|anacrontab|profile(?:\.d\/.*)?|rc\.local|init\.d\/.*|systemd\/.*|pam\.d\/.*|ssh\/.*|bash\.bashrc|zshrc|environment|launchd\.conf)|\/spool\/cron\/.*|\.config\/(?:systemd|autostart|fish\/config\.fish).*|(?:^|\/)\.(?:bash|zsh)(?:rc|_profile|env|_login|_logout)|(?:^|\/)\.z?(?:profile|login)|Launch(?:Agents|Daemons)\/.*|\.git\/hooks\/.*)$/;

/** The file curl or wget saves to. */
export function savedTo(prog, args) {
  const [short, long] = prog === 'curl' ? [/^-[a-zA-Z#]*?o(.*)$/s, /^--output(?:=(.*))?$/s] : [/^-[a-zA-Z]*?O(.*)$/s, /^--output-document(?:=(.*))?$/s];
  const at = args.findIndex((a, n) => (short.test(a) && !/^-[XHAeubdFT]/.test(a)) || long.test(a));
  return at === -1 ? undefined : (short.exec(args[at]) ?? long.exec(args[at]))[1] || args[at + 1];
}

/** Files a command writes: redirects, and the targets of tee, cp, mv, ln, install and sed -i. */
export function writes(cmd) {
  const [prog, ...args] = cmd.words;
  const out = cmd.redirects.filter((r) => /^(?:&?>|<>)/.test(r.op) && r.to && !/^[\d-]+$/.test(r.to)).map((r) => r.to);
  const names = args.filter((a) => !a.startsWith('-'));
  if (prog === 'tee' || prog === 'truncate' || (prog === 'sed' && args.some((a) => /^(?:-\w*i|--in-place)/.test(a))) || (prog === 'perl' && args.some((a) => /^-\w*i/.test(a)))) out.push(...names);
  if (/^(?:cp|mv|ln|install|rsync)$/.test(prog) && names.length > 1) out.push(names.at(-1));
  if (prog === 'dd') for (const a of args) if (a.startsWith('of=')) out.push(a.slice(3));
  if (prog === 'curl' || prog === 'wget') { const to = savedTo(prog, args); if (to) out.push(to); }
  if (prog === 'sort') { const at = args.indexOf('-o'); if (at !== -1 && args[at + 1]) out.push(args[at + 1]); }
  return out;
}

