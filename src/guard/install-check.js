// Scans the packages that a command would install.
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { parseSpec } from '../scanner/registry.js';
import { visible } from '../shared/text.js';
import { expand } from './command-rules.js';
import { installs } from './installs.js';

const describe = (p) => {
  const top = [...p.findings].sort((a, b) => ['block', 'high', 'medium', 'info'].indexOf(a.level) - ['block', 'high', 'medium', 'info'].indexOf(b.level)).filter((f) => f.level !== 'info').slice(0, 4);
  const jev = typeof p.jev === 'number' ? ` Jev puts the chance that it is malicious at ${Math.round(p.jev * 100)}%.` : '';
  return `${p.name}@${p.version}: ${top.map((f) => f.message + (f.file ? ` (${visible(f.file)}${f.line ? `:${f.line}` : ''})` : '')).join('; ') || 'flagged by Jev'}.${jev}`;
};

export async function checkInstalls(line, cwd, scan) {
  const out = { level: null, reasons: [], notes: [] };
  const raise = (l, why) => { out.reasons.push(why); if (out.level !== 'block') out.level = l; };
  for (const job of installs(line)) {
    if (job.other) { out.notes.push(`${job.tool} installs are not scanned yet; only npm packages are.`); continue; }
    const dir = resolve(cwd, expand(job.dir ?? '.'));
    if (job.registry && !/^https:\/\/registry\.npmjs\.org\/?$/.test(job.registry)) { raise('review', `it installs from another registry (${visible(job.registry)}), which can't be scanned`); continue; }
    if (job.specs.some((s) => /[$*]/.test(s))) { raise('review', 'the package name is built while the command runs, so it could not be scanned'); continue; }
    const local = (s) => { const p = parseSpec(s); return job.run && p.name && !/@(?!$)/.test(s.slice(1)) && existsSync(join(dir, 'node_modules', '.bin', p.name.split('/').pop())); };
    const specs = job.specs.filter((s) => parseSpec(s).kind !== 'local' && !local(s));
    const jobs = [];
    if (specs.length) jobs.push({ specs });
    if ((job.project || (!job.run && !existsSync(join(dir, 'node_modules')))) && existsSync(join(dir, 'package.json'))) jobs.push({ project: dir });
    for (const j of jobs) {
      const { report, error } = await scan({ ...j, opts: { source: 'agent-install' } });
      const what = j.specs ? j.specs.join(', ') : 'the packages this project needs';
      if (error) { raise('review', `${what} could not be scanned: ${error}`); continue; }
      const bad = report.packages.filter((p) => p.verdict === 'block'), odd = report.packages.filter((p) => p.verdict === 'review');
      for (const p of bad.slice(0, 5)) raise('block', describe(p));
      for (const p of odd.slice(0, 5)) raise('review', describe(p));
      if (bad.length + odd.length > 10) out.reasons.push(`and ${bad.length + odd.length - 10} more`);
      for (const p of report.problems) raise('review', p);
      if (report.verdict === 'ok') out.notes.push(`Scanned ${report.packages.length} npm packages for ${what}: nothing suspicious found.`);
      if (report.note) out.notes.push(report.note);
    }
  }
  return out;
}
