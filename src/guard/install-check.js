// Scans the packages that a command would install.
import { existsSync } from 'node:fs';
import { basename, join, resolve } from 'node:path';
import { parseRequirement } from '../scanner/python-versions.js';
import { parseSpec } from '../scanner/registry.js';
import { visible } from '../shared/text.js';
import { expand } from './places.js';
import { installs } from './installs.js';

const describe = (p) => {
  const top = [...p.findings].sort((a, b) => ['block', 'high', 'medium', 'info'].indexOf(a.level) - ['block', 'high', 'medium', 'info'].indexOf(b.level)).filter((f) => f.level !== 'info').slice(0, 4);
  const jev = typeof p.jev === 'number' ? ` Jev puts the chance that it is malicious at ${Math.round(p.jev * 100)}%.` : '';
  return `${p.name}@${p.version}: ${top.map((f) => f.message + (f.file ? ` (${visible(f.file)}${f.line ? `:${f.line}` : ''})` : '')).join('; ') || 'flagged by Jev'}.${jev}`;
};

/** What to scan for an npm install. */
function npmJobs(job, dir) {
  const ready = (s) => { const p = parseSpec(s); return job.run && p.name && !/@(?!$)/.test(s.slice(1)) && existsSync(join(dir, 'node_modules', '.bin', p.name.split('/').pop())); };
  const specs = job.specs.filter((s) => parseSpec(s).kind !== 'local' && !ready(s));
  const project = (job.project || (!job.run && !existsSync(join(dir, 'node_modules')))) && existsSync(join(dir, 'package.json'));
  return [specs.length && { specs }, project && { project: dir, opts: { only: 'npm' } }].filter(Boolean);
}

/** What to scan for a Python install. */
function pythonJobs(job, dir) {
  const specs = job.specs.filter((s) => parseRequirement(s.slice(5)).kind !== 'local');
  const files = job.files.map((f) => resolve(dir, expand(f))).filter((f) => existsSync(f));
  const ready = job.ifNew && existsSync(join(dir, '.venv')); // `uv run` installs the project only the first time
  const project = job.project && !ready && ['pyproject.toml', 'requirements.txt', 'Pipfile.lock'].some((f) => existsSync(join(dir, f)));
  return [specs.length && { specs }, files.length && { requirements: files }, project && { project: dir, opts: { only: 'pypi' } }].filter(Boolean);
}

export async function checkInstalls(line, cwd, scan) {
  const out = { level: null, reasons: [], notes: [] };
  const raise = (l, why) => { out.reasons.push(why); if (out.level !== 'block') out.level = l; };
  for (const job of installs(line)) {
    if (job.other) { out.notes.push(`${job.tool} installs are not scanned yet; only npm and Python packages are.`); continue; }
    const dir = resolve(cwd, expand(job.dir ?? '.'));
    if (job.registry && (job.python || !/^https:\/\/registry\.npmjs\.org\/?$/.test(job.registry))) { raise('review', `it installs from another registry (${visible(job.registry)}), which can't be scanned`); continue; }
    if ([...job.specs, ...job.files ?? []].some((s) => (job.python ? /\$/ : /[$*]/).test(s))) { raise('review', 'the package name is built while the command runs, so it could not be scanned'); continue; }
    for (const f of job.files ?? []) {
      if (/^\w+:\/\//.test(f)) raise('review', `it installs a list of packages from ${visible(f)}, which can't be scanned`);
      else if (!existsSync(resolve(dir, expand(f)))) out.notes.push(`${visible(f)} does not exist yet, so the packages it lists were not scanned.`);
    }
    const jobs = job.python ? pythonJobs(job, dir) : npmJobs(job, dir);
    for (const j of jobs) {
      const { report, error } = await scan({ ...j, opts: { ...j.opts, source: 'agent-install' } });
      const what = j.specs ? j.specs.map((s) => s.replace(/^pypi:/, '')).join(', ') : j.requirements ? j.requirements.map((f) => visible(basename(f))).join(', ') : 'the packages this project needs';
      if (error) { raise('review', `${what} could not be scanned: ${error}`); continue; }
      const bad = report.packages.filter((p) => p.verdict === 'block'), odd = report.packages.filter((p) => p.verdict === 'review');
      for (const p of bad.slice(0, 5)) raise('block', describe(p));
      for (const p of odd.slice(0, 5)) raise('review', describe(p));
      if (bad.length + odd.length > 10) out.reasons.push(`and ${bad.length + odd.length - 10} more`);
      for (const p of report.problems) raise('review', p);
      const n = report.packages.length;
      if (report.verdict === 'ok' && n) out.notes.push(`Scanned ${n} ${job.python ? 'Python' : 'npm'} package${n === 1 ? '' : 's'} for ${what}: nothing suspicious found.`);
      for (const note of report.notes ?? []) if (!out.notes.includes(note)) out.notes.push(note);
    }
  }
  return out;
}
