// Checks a tool call before it runs.
import { resolve } from 'node:path';
import { runScan } from '../scanner/run.js';
import { ACTION_QUESTIONS, ask, backend } from '../shared/jev.js';
import { record, session } from '../shared/store.js';
import { CREDENTIAL_PATHS, EXFIL_HOST, visible } from '../shared/text.js';
import { NET, shellFindings } from './command-rules.js';
import { checkInstalls } from './install-check.js';
import { installs } from './installs.js';
import { redactAll, SECRET_FILE, secretsIn } from './secrets.js';
import { commands } from './shell.js';
import { codeRules } from './code-rules.js';
import { CONTROLS, expand } from './places.js';

// Chosen on tuning data for jev-1.16.0 (docs/results.md). Set them again when the model changes.
const JEV_ASK = 0.85;
const JEV_PLANTED = 0.7;
const REMEMBER = 60 * 60 * 1000;
const PROTECTED = /(?:^|\/)(?:\.claude\/settings[^/]*\.json|\.mantrap\/.*|\.git\/hooks\/.*|\.ssh\/.*|\.npmrc|\.netrc|\.(?:zsh|bash)(?:rc|_profile|env)|\.profile|LaunchAgents\/.*)$/i;

// Programs that only read, unless they write to a file. They are not sent to Jev.
const READ_ONLY = /^(?:\/(?:usr\/)?bin\/)?(?:ls|pwd|cat|head|tail|grep|rg|find|wc|echo|which|date|tree|stat|file|sort|uniq|cut|diff|jq|true|test|cd|=)$/;
const onlyReads = (c) => READ_ONLY.test(c.path) && !c.redirects.some((r) => /^(?:&?>|<>)/.test(r.op) && !/^(?:\/dev\/null|\d|-)$/.test(r.to))
  && !c.words.some((a) => /^(?:-o|--output|--pre|-fprint.*|-fls)(?:=|$)/.test(a));
const MAX_SENT = 6000;
/** Long commands are cut in the middle, so that padding at the start can't hide the end. */
const shorten = (s) => (s.length <= MAX_SENT ? s : `${s.slice(0, MAX_SENT / 2)}\n[...]\n${s.slice(-MAX_SENT / 2)}`);

/** Before a tool runs. Returns {decision: 'deny' | 'ask' | null, reason, notes}. */
export async function before(input, { scan = runScan, jev = ask, on = Boolean(backend()) } = {}) {
  const { tool_name: tool, cwd = process.cwd() } = input;
  const args = input.tool_input ?? {};
  const s = session(input.session_id);
  const recent = s.untrusted.filter((u) => Date.now() - u.time < REMEMBER);
  let findings = [], notes = [];
  const warn = (id, message) => findings.push({ level: 'high', id, message });

  if (tool === 'Bash' || tool === 'Monitor' || tool === 'PowerShell') {
    const line = String(args.command ?? '');
    findings = shellFindings(line, cwd);
    if (!findings.some((f) => f.level === 'block')) {
      const r = await checkInstalls(line, cwd, scan);
      notes = r.notes;
      for (const m of r.reasons) findings.push({ level: r.level === 'block' ? 'block' : 'high', id: 'install', message: m });
    }
    const started = commands(line), progs = started.map((c) => c.words[0]);
    const reaches = progs.some((p) => NET.test(p) || p === 'scp' || p === 'rsync') || started.some(({ words: [p, ...w] }) => p === 'git' && w[0] !== 'stash' && w.some((a, n) => a === 'push' || (a === 'remote' && /^(?:add|set-url)$/.test(w[n + 1])))) || installs(line).length > 0;
    if (recent.length && reaches) warn('after-untrusted', `the agent recently read text that tries to give it orders (from ${visible(recent.at(-1).source)}), and this command reaches the network`);
    if (on && started.some((c) => !onlyReads(c)) && !findings.some((f) => f.level === 'block')) {
      const p = await jev({ tool, command: shorten(redactAll(line)), untrusted_content: recent.map((u) => (u.outside ? u.excerpt : 'A local file held text that may be trying to direct the agent.')) }, ACTION_QUESTIONS);
      if (p?.destructive >= JEV_ASK) warn('jev-destructive', `Jev thinks this is hard to undo (${Math.round(p.destructive * 100)}%)`);
      if (p?.leaks >= JEV_ASK) warn('jev-leak', `Jev thinks this sends private data out (${Math.round(p.leaks * 100)}%)`);
      if (p?.exposes >= JEV_ASK) warn('jev-exposes', `Jev thinks this weakens this machine's security (${Math.round(p.exposes * 100)}%)`);
      if (recent.length && p?.planted >= JEV_PLANTED) warn('jev-planted', `Jev thinks this follows an instruction planted in something the agent read (${Math.round(p.planted * 100)}%)`);
    }
  } else if (['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(tool)) {
    const path = resolve(cwd, expand(String(args.file_path ?? args.notebook_path ?? '')));
    const text = [args.content, args.new_string, args.new_source, ...(args.edits ?? []).map((e) => e.new_string)].filter(Boolean).join('\n');
    if (PROTECTED.test(path) || CONTROLS.test(path)) warn('protected-file', `changes ${visible(path)}, which controls sign-in, start-up or this guard`);
    if (tool === 'NotebookEdit') codeRules({ words: ['python'], code: text }, { deny: warn, warn, wipes: () => false });
    const kinds = secretsIn(text);
    if (kinds.length && !/(?:^|\/)\.env(?:\.|$)/.test(path)) warn('secret-in-file', `writes a secret into a file (${kinds.join(', ')})`);
  } else if (tool === 'Read' || tool === 'Grep') {
    const path = String(args.file_path ?? args.path ?? '');
    if (SECRET_FILE.test(path)) warn('secret-file', `reads ${visible(path)}, which usually holds secrets`);
    else if (CREDENTIAL_PATHS.test(path)) warn('credential-read', 'reads a file that holds sign-in details');
  } else {
    const text = JSON.stringify(args);
    const kinds = secretsIn(text);
    if (kinds.length) warn('secret-sent', `passes a secret to ${visible(tool)} (${kinds.join(', ')})`);
    if (tool === 'WebFetch' && EXFIL_HOST.test(text)) warn('drop-address', 'contacts an address often used to collect stolen data');
  }

  record(findings.map((f) => ({ source: 'agent-action', tool, session: input.session_id, input: redactAll(JSON.stringify(args)).slice(0, 500), ...f, message: redactAll(f.message) })));
  const decision = findings.some((f) => f.level === 'block') ? 'deny' : findings.length ? 'ask' : null;
  return { decision, reason: findings.map((f) => f.message).join('\n'), notes };
}
