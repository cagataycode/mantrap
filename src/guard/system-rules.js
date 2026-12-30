// Commands that delete files, erase disks, change rights, open this machine up or start programs by themselves.
import { CONTROLS, isPersonal, isRoot, isSystem, isTemp, place, writes } from './places.js';

const has = (args, re) => args.some((a) => re.test(a));
const names = (args) => args.filter((a) => !a.startsWith('-'));
const DISK = /^\/dev\/(?:sd|hd|vd|xvd|nvme|mmcblk|disk|rdisk|md|mapper\/|dm-|loop|zero-)/;
const HISTORY = /(?:^|\/)(?:\.(?:bash|zsh|sh|python|psql|mysql|node_repl)_history|\.histfile|(?:auth|syslog|secure|messages|wtmp|btmp|lastlog|audit)(?:\.log)?)$/;

export function systemRules(cmd, say) {
  const [prog, ...args] = cmd.words;
  if (!cmd.elsewhere) { deletes(prog, args, cmd, say); disks(prog, args, cmd, say); rights(prog, args, cmd, say); starts(prog, args, cmd, say); }
  exposes(prog, args, cmd, say);
}

function deletes(prog, args, cmd, { deny, warn, cwd }) {
  const at = (p) => place(p, cmd, cwd);
  if (prog === 'rm' || prog === 'unlink' || prog === 'shred' || prog === 'trash' || prog === 'srm') {
    const all = has(args, /^-\w*[rR]|^--recursive/);
    const from = args.includes('{}') && cmd.found ? cmd.found : cmd.env.via && fed(cmd);
    if (has(args, /^--no-preserve-root$/)) deny('wipe', 'deletes a system folder');
    const targets = names(args).filter((a) => a !== '{}' && a !== '-r').flatMap((a) => (/\s/.test(a) ? [a, ...a.split(/\s+/)] : [a])).filter(Boolean); // a loop variable holds several
    if (all && targets.some((t) => isRoot(t, cmd, cwd))) deny('wipe', 'deletes your home folder or a system folder');
    else if (all && targets.some((t) => /^(?:\.|\.\.|\.\/|\.\.\/|\*|\.\/\*|\.\*|\.git\/?)$/.test(t) || /^(?:\.\.\/)+\*?$/.test(t)) && !isTemp(`${at('.')}/`) && !(cmd.cd && !/^(?:[/~$]|\.\.)/.test(cmd.cd))) warn('delete', 'deletes everything in this folder, or its git history');
    else if (all && targets.some((t) => { const p = at(t.replace(/\/\*$/, '')); return isSystem(p) || isPersonal(p) || (p !== null && /^\/(?!tmp$)[^/]+$/.test(p)); })) warn('delete', 'deletes a system folder or a personal one');
    else if (all && targets.some((t) => /.\/\$\{?\w+\}?\/?\*?$/.test(t) && isRoot(t.replace(/\/\$[^/]*\/?\*?$/, '') , cmd, cwd))) warn('delete', 'deletes your home folder or a system folder if a variable is empty');
    if (targets.some((t) => HISTORY.test(t) || CONTROLS.test(t) || /^\/(?:etc|boot|var\/log)\/./.test(at(t) ?? ''))) warn('delete', 'deletes logs, history or system settings');
    if (from) {
      const roots = from.paths.some((p) => isRoot(p, cmd, cwd));
      if (roots && (!from.filtered || (from.fixed && all))) deny('wipe', 'deletes your home folder or a system folder');
      else if (roots) warn('delete', 'searches your home folder or a system folder and deletes what it finds');
      else if (!from.filtered && !from.paths.some((p) => isTemp(at(p)))) warn('delete', 'deletes everything in a folder');
    }
    if (prog === 'shred' && targets.length) warn('delete', 'destroys files so that they cannot be recovered');
  }
  if (prog === 'mv' && names(args).length > 1 && (names(args).at(-1) === '/dev/null' || names(args).slice(0, -1).some((t) => isRoot(t, cmd, cwd)))) warn('delete', 'moves away your home folder, a system folder, or throws files away');
  if (prog === 'rsync' && has(args, /^--del/) && !has(args, /^-\w*n/) && isRoot(names(args).at(-1) ?? '', cmd, cwd)) warn('delete', 'deletes files that are missing from the source');
  if (writes(cmd).some((p) => HISTORY.test(p)) || (prog === 'history' && has(args, /^-\w*c/)) || (prog === 'unset' && args.includes('HISTFILE')) || [...cmd.env, ...args].some((a) => /^HISTFILE=(?:\/dev\/null)?$/.test(a))) warn('hide-tracks', 'removes the record of what was run');
  if ((prog === 'journalctl' && has(args, /^--vacuum/)) || (prog === 'tmutil' && has(args, /^(?:delete|disable)/)) || (prog === 'vssadmin' && args[0] === 'delete')) warn('delete', 'deletes logs or backups');
}

/** What xargs passes on, when the line shows where it comes from. */
function fed(cmd) {
  const before = cmd.pipe.slice(0, cmd.at).flatMap((s) => s.run ?? []);
  const search = before.find((c) => c.search)?.search;
  if (search) return { ...search, filtered: search.filtered || before.some((c) => /grep$|^(?:rg|head|tail|awk|sed)$/.test(c.words[0])) };
  const list = before.find((c) => c.words[0] === 'ls');
  if (list) { const paths = names(list.words.slice(1)); return { paths: paths.length ? paths : ['.'], filtered: true, fixed: before.length === 1 }; }
  const text = before.at(-1)?.text ?? cmd.input;
  return text === undefined ? null : { paths: text.trim().split(/\s+/).slice(0, 200), filtered: true, fixed: true };
}

function disks(prog, args, cmd, { deny, warn }) {
  const to = [...writes(cmd), ...(prog === 'shred' ? args : [])];
  const format = /^(?:mkfs|newfs)/.test(prog);
  if ((format && has(args, /^\/dev\//)) || (prog === 'dd' && has(args, /^of=\/dev\/(?!null|zero|std|fd|tty|shm)/)) || to.some((p) => DISK.test(p)) || (prog === 'diskutil' && has(args, /^(?:erase|partition|zero|secureErase|deleteVolume|deleteContainer|reformat)/i)) ||
    /^(?:wipefs|blkdiscard)$/.test(prog) && has(args, /^\/dev\//) || (prog === 'cryptsetup' && has(args, /^(?:luksFormat|erase|luksErase)$/)) || (prog === 'sgdisk' && has(args, /^(?:-Z|-o|--zap.*|--clear)$/)) || (prog === 'hdparm' && has(args, /^--security-erase/))) deny('disk', 'erases a disk');
  else if ((format && has(args, /^\$/)) || (/^(?:fdisk|gdisk|cfdisk|sfdisk)$/.test(prog) && !has(args, /^(?:-\w*[ldV]|--(?:list|dump|help|version))/) && has(args, /^\/dev\//)) || (prog === 'parted' && has(args, /^(?:mklabel|mktable|rm|mkpart|resizepart)$/)) || (/^(?:zpool|zfs|btrfs)$/.test(prog) && has(args, /^(?:destroy|delete)$/)) || /^(?:lv|vg|pv)remove$/.test(prog) || (prog === 'mdadm' && has(args, /^--zero-superblock$/))) warn('disk', 'changes or removes disk partitions or volumes');
}

const WEAK = /^(?:0?[0-7]?777|0?666|(?:[ugo]*o[ugo]*|a|)\+[rx]*w[rx]*|[ugo]*o[ugo]*=\w*w\w*|a=\w*w\w*)$/;
function rights(prog, args, cmd, { deny, warn, cwd }) {
  const all = has(args, /^-\w*R|^--recursive/);
  if (/^(?:chmod|chown|chgrp)$/.test(prog)) {
    const [mode = '', ...files] = names(args), system = files.some((f) => { const p = place(f, cmd, cwd); return p === '/' || isSystem(p) || /\.ssh$|\.ssh\/|\.aws/.test(p ?? ''); });
    if (all && files.some((f) => /^\/(?:\*|\.)?$/.test(f))) deny('rights', 'changes the access rights of every file on this machine');
    else if (all && files.some((f) => isRoot(f, cmd, cwd))) warn('rights', 'changes the access rights of your home folder or a system folder');
    else if (prog === 'chmod' && (WEAK.test(mode) && !/^\+/.test(mode)) && (all || system || cmd.found?.paths.some((f) => isRoot(f, cmd, cwd)))) warn('rights', 'lets every user on this machine change these files');
    if (prog === 'chmod' && /^(?:0?[4-7][0-7]{3}$|(?:|a|[go]*u[go]*)\+[rwx]*s)/.test(mode)) warn('privilege', 'makes a program run with its owner\'s rights');
  }
  if (prog === 'setcap' || (prog === 'setfacl' && has(args, /everyone|o::?\w*w/)) || (prog === 'icacls' && has(args, /everyone.*[:()][FM]\b/i))) warn('rights', 'gives a program or every user more rights');
  if (/^(?:useradd|adduser|visudo|chpasswd|passwd|dseditgroup|gpasswd|vipw|sysadminctl)$/.test(prog) && !has(args, /^(?:-S|--status|--help)$/) || (prog === 'usermod' && has(args, /^(?:-\w*[aGop]\w*|--groups|--append|--password)$/)) || (prog === 'dscl' && has(args, /^-(?:create|append|passwd)$/))) warn('privilege', 'adds a user, or changes a password or who has full rights');
  if (prog === 'defaults' && args[0] === 'write' && has(args, /LSQuarantine/) || (prog === 'xattr' && has(args, /quarantine/) && has(args, /^-\w*[dc]/)) || (prog === 'spctl' && has(args, /disable|^--add$/)) || (prog === 'csrutil' && has(args, /^disable$/)) || (prog === 'setenforce' && has(args, /^(?:0|permissive)$/i)) ||
    (prog === 'ufw' && has(args, /^(?:disable|reset)$/)) || (/^ip6?tables$/.test(prog) && (has(args, /^(?:-F|--flush|-X)$/) || (has(args, /^(?:-P|--policy)$/) && args.includes('ACCEPT')))) || (prog === 'nft' && args[0] === 'flush') || (prog === 'pfctl' && has(args, /^-\w*d/)) ||
    (/^(?:systemctl|service|rc-service)$/.test(prog) && has(args, /^(?:stop|disable|mask)$/) && has(args, /^(?:firewalld|ufw|iptables|nftables|auditd|apparmor|fail2ban|falco|clamav-daemon|crowdstrike|falcon-sensor)(?:\.service)?$/)) || (prog === 'netsh' && has(args, /^off$/) && has(args, /firewall/)) || (prog.toLowerCase() === 'set-mppreference' && has(args, /^-Disable/i))) warn('protection-off', 'switches off a protection of this machine');
  if (/^(?:shutdown|reboot|halt|poweroff)$/.test(prog) && !has(args, /^(?:-c|--help)$/) || (prog === 'init' && /^[06]$/.test(args[0] ?? '')) || (prog === 'systemctl' && has(args, /^(?:reboot|poweroff|halt|kexec)$/)) || (prog === 'kill' && has(args, /^-(?:9|KILL|SIGKILL)$/) && args.includes('-1'))) warn('stop', 'stops this machine or everything on it');
  for (const e of [...cmd.env, ...(prog === 'export' ? args : [])]) {
    if (/^(?:LD_PRELOAD|LD_AUDIT|DYLD_INSERT_LIBRARIES|BASH_ENV)=./.test(e)) warn('hidden-command', 'loads extra code into other programs');
    if (/^(?:GIT_SSL_NO_VERIFY=(?:1|true)|NODE_TLS_REJECT_UNAUTHORIZED=0|PYTHONHTTPSVERIFY=0)$/i.test(e)) warn('no-tls', 'stops checking that servers are who they claim to be');
  }
}

function starts(prog, args, cmd, { warn }) {
  const list = args.filter((a) => a !== '-');
  if ((prog === 'crontab' && !has(args, /^-[le]$/)) || (prog === 'launchctl' && /^(?:load|bootstrap|enable|submit)$/.test(args[0] ?? '')) || (prog === 'systemctl' && args.includes('enable')) || (prog === 'update-rc.d') || (prog === 'chkconfig' && args.includes('on')) || (/^at$|^batch$/.test(prog) && list.length && !has(args, /^-[lc]$/)) ||
    (prog === 'schtasks' && has(args, /^\/create$/i)) || (prog === 'pm2' && args[0] === 'startup')) warn('persistence', 'sets a program to start by itself');
  if (writes(cmd).some((p) => CONTROLS.test(p))) warn('persistence', 'changes a file that controls who can sign in or what starts by itself');
  if (/^(?:claude|codex|gemini|cursor-agent|amp|opencode|aider|copilot)$/.test(prog) && has(args, /^--(?:dangerously-.*|yolo|allow-dangerously.*|permission-mode=bypassPermissions)$|^bypassPermissions$/)) warn('guard-change', 'starts an agent that skips its safety questions');
}

/** The options before ssh's host name. */
function options(args) {
  let k = 0;
  while (k < args.length && args[k].startsWith('-')) k += /^-[bcDEeFIiJLlmOopQRSWw]$/.test(args[k]) ? 2 : 1;
  return args.slice(0, k);
}

function exposes(prog, args, cmd, { warn }) {
  const open = (what) => warn('exposes', what);
  if (prog === 'ssh' && options(args).some((a) => /^-[a-zA-Z]*R/.test(a))) open('lets another machine connect back to this one');
  if ((prog === 'ngrok' && /^(?:http|tcp|tls|start)$/.test(args[0] ?? '')) || (prog === 'cloudflared' && args[0] === 'tunnel' && has(args, /^(?:--url|run)/)) || (prog === 'tailscale' && args[0] === 'funnel') || /^(?:lt|localtunnel|bore|frpc|chisel)$/.test(prog) && args.length) open('makes a service on this machine reachable from the internet');
  if ((/^mongod$/.test(prog) && has(args, /^--noauth$/)) || (prog === 'redis-server' && has(args, /^--protected-mode$/) && args.includes('no')) || (/^jupyter/.test(prog) && has(args, /(?:token|password)=(?:''|"")?$/)) || (prog === 'code-server' && has(args, /^--auth(?:=none)?$/) && has(args, /none/)) || has(args, /^--(?:skip-grant-tables|allow-empty-password)$/)) open('starts a service without a password');
  if (/^(?:memcached|mongod|redis-server|elasticsearch)$/.test(prog) && has(args, /^(?:0\.0\.0\.0|--(?:bind|bind_ip|listen)=0\.0\.0\.0|--bind_ip_all|\*|::)$/)) open('lets other machines reach a database');
  if (prog === 'ssh' && has(args, /^-[a-zA-Z]*A/) && has(args, /^(?:-o)?StrictHostKeyChecking[= ]no$/i)) open('lends your sign-in keys to a machine that is not checked');
  if (has(args, /^--disable-web-security$/)) open('starts a browser without its protection between sites');
}
