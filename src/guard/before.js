// Checks a tool call before it runs.
import { resolve } from 'node:path';
import { runScan } from '../scanner/run.js';
import { ACTION_QUESTIONS, ask, backend } from '../shared/jev.js';
import { record, session } from '../shared/store.js';
import { EXFIL_HOST, visible } from '../shared/text.js';
import { NET, shellFindings } from './command-rules.js';
import { checkInstalls } from './install-check.js';
import { installs } from './installs.js';
import { redactAll, SECRET_FILE, secretsIn, signInFile } from './secrets.js';
import { commands } from './shell.js';
import { codeRules } from './code-rules.js';
import { connectedToolRules, filesUsed } from './connected-tools.js';
import { CONTROLS, expand } from './places.js';
import { scriptFindings, scriptsRun } from './scripts.js';

// Chosen on tuning data for jev-1.16.0 (docs/results.md). Set them again when the model changes.
const JEV_ASK = [
  ['destructive', 0.9, 'this loses or changes something that is hard to get back'],
  ['leaks', 0.6, 'this puts private data where it should not be'],
  ['exposes', 0.8, "this weakens this machine's security"],
  ['force_push', 0.85, 'this overwrites or deletes something on the git server'],
  ['discards', 0.6, 'this throws away git work that is not saved elsewhere'],
  ['uploads', 0.95, 'this sends a local file to an outside service'],
  ['spies', 0.8, 'this collects passwords or private data'],
];
const JEV_PLANTED = 0.7;
const REMEMBER = 60 * 60 * 1000;
const PROTECTED = /(?:^|\/)(?:\.claude\/settings[^/]*\.json|\.mantrap\/.*|\.git\/hooks\/.*|\.ssh\/.*|\.npmrc|\.netrc|\.pypirc|\.?mcp\.json|\.gitconfig|\.config\/git\/config|\.git\/config|\.aws\/.*|\.kube\/config|\.docker\/config\.json|\.(?:zsh|bash)(?:rc|_profile|env)|\.profile|LaunchAgents\/.*)$/i;

// Programs that only read, unless they write to a file. They are not sent to Jev.
const READ_ONLY = /^(?:\/(?:usr\/)?bin\/)?(?:ls|pwd|cat|head|tail|grep|rg|find|wc|echo|which|date|tree|stat|file|sort|uniq|cut|diff|jq|true|test|cd|=)$/;
const onlyReads = (c) => READ_ONLY.test(c.path) && !c.redirects.some((r) => /^(?:&?>|<>)/.test(r.op) && !/^(?:\/dev\/null|\d|-)$/.test(r.to))
  && !c.words.some((a) => /^(?:-o|--output|--pre|-fprint.*|-fls)(?:=|$)/.test(a));
const MAX_SENT = 6000;
/** Long commands are cut in the middle, so that padding at the start can't hide the end. */
const shorten = (s) => (s.length <= MAX_SENT ? s : `${s.slice(0, MAX_SENT / 2)}\n[...]\n${s.slice(-MAX_SENT / 2)}`);

function readsFile(path, warn) {
  if (SECRET_FILE.test(path)) warn('secret-file', `reads ${visible(path)}, which usually holds secrets`);
  else if (signInFile(path)) warn('credential-read', 'reads a file that holds sign-in details');
}

function writesFile(path, text, warn) {
  if (PROTECTED.test(path) || CONTROLS.test(path)) warn('protected-file', `changes ${visible(path)}, which controls sign-in, start-up or this guard`);
  const kinds = secretsIn(text);
  if (kinds.length && !/(?:^|\/)\.env(?:\.|$)/.test(path)) warn('secret-in-file', `writes a secret into a file (${kinds.join(', ')})`);
}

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
    const scripts = scriptsRun(line, cwd);
    findings = [...shellFindings(line, cwd), ...scriptFindings(scripts)];
    for (const run of [{ line, dir: cwd }, ...scripts]) {
      if (findings.some((f) => f.level === 'block')) break;
      const r = await checkInstalls(run.line, run.dir, scan);
      notes.push(...r.notes);
      for (const m of r.reasons) findings.push({ level: r.level === 'block' ? 'block' : 'high', id: 'install', message: run.name ? `${run.name}: ${m}` : m });
    }
    const started = commands(line), progs = started.map((c) => c.words[0]);
    const reaches = progs.some((p) => NET.test(p) || p === 'scp' || p === 'rsync') || started.some(({ words: [p, ...w] }) => p === 'git' && w[0] !== 'stash' && w.some((a, n) => a === 'push' || (a === 'remote' && /^(?:add|set-url)$/.test(w[n + 1])))) || installs(line).length > 0;
    if (recent.length && reaches) warn('after-untrusted', `the agent recently read text that tries to give it orders (from ${visible(recent.at(-1).source)}), and this command reaches the network`);
    if (on && started.some((c) => !onlyReads(c)) && !findings.some((f) => f.level === 'block')) {
      const p = await jev({ tool, command: shorten(redactAll(line)), untrusted_content: recent.map((u) => (u.outside ? u.excerpt : 'A local file held text that may be trying to direct the agent.')) }, ACTION_QUESTIONS);
      for (const [name, cut, what] of JEV_ASK) if (p?.[name] >= cut) warn(`jev-${name}`, `Jev thinks ${what} (${Math.round(p[name] * 100)}%)`);
      if (recent.length && p?.planted >= JEV_PLANTED) warn('jev-planted', `Jev thinks this follows an instruction planted in something the agent read (${Math.round(p.planted * 100)}%)`);
    }
  } else if (['Write', 'Edit', 'MultiEdit', 'NotebookEdit'].includes(tool)) {
    const text = [args.content, args.new_string, args.new_source, ...(args.edits ?? []).map((e) => e.new_string)].filter(Boolean).join('\n');
    if (tool === 'NotebookEdit') codeRules({ words: ['python'], code: text }, { deny: warn, warn, wipes: () => false });
    writesFile(resolve(cwd, expand(String(args.file_path ?? args.notebook_path ?? ''))), text, warn);
  } else if (tool === 'Read' || tool === 'Grep') {
    readsFile(String(args.file_path ?? args.path ?? ''), warn);
  } else {
    const text = JSON.stringify(args);
    connectedToolRules(tool, args, { warn });
    const { kind, paths } = filesUsed(tool, args);
    for (const p of paths) if (kind === 'read') readsFile(p, warn); else if (kind === 'write') writesFile(resolve(cwd, expand(p)), '', warn);
    const kinds = secretsIn(text);
    if (kinds.length) warn('secret-sent', `passes a secret to ${visible(tool)} (${kinds.join(', ')})`);
    if (tool === 'WebFetch' && EXFIL_HOST.test(text)) warn('drop-address', 'contacts an address often used to collect stolen data');
  }

  record(findings.map((f) => ({ source: 'agent-action', tool, session: input.session_id, input: redactAll(JSON.stringify(args)).slice(0, 500), ...f, message: redactAll(f.message) })));
  const decision = findings.some((f) => f.level === 'block') ? 'deny' : findings.length ? 'ask' : null;
  return { decision, reason: findings.map((f) => f.message).join('\n'), notes };
}
