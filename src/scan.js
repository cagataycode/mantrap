import { fetchPackage, resolveTree, packument, advisories, parseSpec, REGISTRY } from './registry.js';
import { inspectPackage, inspectHistory } from './signals.js';
import { ruleVerdict, withJev, worst } from './verdict.js';
import { ask, backend, PACKAGE_QUESTIONS } from './jev.js';
import { readJson, writeJson, record } from './store.js';
import { createHash } from 'node:crypto';

const RULES = 4; // raise when the rules change, so old cached results are not reused

async function contents(pkg) {
  const key = createHash('sha256').update(`${RULES}|${pkg.name}|${pkg.version}|${pkg.integrity}`).digest('hex');
  const hit = readJson('cache', `${key}.json`);
  if (hit) return hit;
  const tar = await fetchPackage(pkg);
  const { findings, manifest, scripts, reached } = inspectPackage(pkg, tar);
  // What Jev would see: a short, bounded view of the parts that matter.
  const main = [...reached, manifest.main, 'index.js'].filter((f) => typeof f === 'string').map((f) => f.replace(/^\.\//, ''));
  const excerpts = {};
  for (const f of [...new Set(main)].slice(0, 3)) if (tar.files.has(f)) excerpts[f] = tar.files.get(f).subarray(0, 4000).toString('utf8');
  const result = { findings, view: { description: String(manifest.description ?? '').slice(0, 300), install_scripts: scripts, excerpts } };
  writeJson(result, 'cache', `${key}.json`);
  return result;
}

/** Does an advisory range cover this version? When the range is too unusual to read, assume that it does. */
export function applies(range, version) {
  const num = (v) => v.split('-')[0].split('.').map(Number);
  const cmp = (a, b) => { const x = num(a), y = num(b); for (let i = 0; i < 3; i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0); return a === b ? 0 : a.includes('-') - b.includes('-') ? (a.includes('-') ? -1 : 1) : a < b ? -1 : 1; };
  if (typeof range !== 'string') return true;
  return range.split('||').some((part) => {
    const tests = [...part.replace(/([<>=]+)\s+/g, '$1').trim().matchAll(/\S+/g)].map(([t]) => /^(<=|>=|<|>|=)?v?(\d[\w.-]*)$/.exec(t));
    if (tests.some((t) => !t)) return true;
    return tests.every(([, op = '=', v]) => { const c = cmp(version, v); return { '<': c < 0, '<=': c <= 0, '>': c > 0, '>=': c >= 0, '=': c === 0 }[op]; });
  });
}

async function scanOne(pkg, { known, jev, alone }) {
  const out = { name: pkg.name, version: pkg.version, direct: Boolean(pkg.direct), verdict: 'ok', findings: [] };
  const bad = known?.[pkg.name]?.filter((a) => (alone || applies(a.vulnerable_versions, pkg.version)) && (a.cwe?.includes('CWE-506') || /\bmalware\b|\bmalicious\b/i.test(a.title))) ?? [];
  if (bad.length) out.findings.push({ level: 'block', id: 'known-malware', message: `listed as malware: ${bad[0].title}`, url: bad[0].url });
  let view;
  try {
    const c = await contents(pkg);
    out.findings.push(...c.findings);
    view = c.view;
  } catch (e) { out.findings.push({ level: 'high', id: 'not-scanned', message: `could not be scanned: ${e.message}` }); }
  // Publishing history is a large download, so fetch it only where it can change the answer.
  if (pkg.direct || out.findings.some((f) => f.level !== 'info' || f.id === 'install-script')) {
    try {
      const doc = await packument(pkg.name);
      out.findings.push(...inspectHistory(pkg, doc));
      // A near-copy of a popular name is worth a question when the package has little history of its own.
      const twin = out.findings.find((f) => f.id === 'lookalike');
      if (twin && pkg.direct && Object.keys(doc.versions).length <= 15) twin.level = 'high';
    }
    catch { out.findings.push({ level: 'info', id: 'no-history', message: 'publishing history could not be read' }); }
  }
  out.verdict = ruleVerdict(out.findings);
  if (jev && view && out.verdict !== 'block' && (pkg.direct || out.findings.some((f) => f.level !== 'info'))) {
    const p = await ask({ package: pkg.name, version: pkg.version, ...view, findings: out.findings.map((f) => `${f.message}${f.excerpt ? `: ${f.excerpt}` : ''}`).slice(0, 15) }, PACKAGE_QUESTIONS);
    if (p) { out.jev = p.malicious; out.verdict = withJev(out.verdict, out.findings, p.malicious); }
    else out.jev = null;
  }
  return out;
}

export async function scanPackages(pkgs, { jev = Boolean(backend()), limit = 1500, source = 'scan' } = {}) {
  const report = { verdict: 'ok', packages: [], problems: [], jev };
  if (pkgs.length > limit) report.problems.push(`only the first ${limit} of ${pkgs.length} packages were scanned`);
  const todo = pkgs.slice(0, limit);
  let known;
  try { known = await advisories(todo); } catch { report.problems.push("npm's malware list could not be reached"); }
  const count = {};
  for (const p of todo) count[p.name] = (count[p.name] ?? 0) + 1;
  const queue = [...todo];
  await Promise.all(Array.from({ length: 12 }, async () => {
    while (queue.length) { const p = queue.shift(); report.packages.push(await scanOne(p, { known, jev, alone: count[p.name] === 1 })); }
  }));
  for (const p of report.packages) report.verdict = worst(report.verdict, p.verdict);
  if (report.problems.length) report.verdict = worst(report.verdict, 'review');
  record(report.packages.flatMap((p) => p.findings.map((f) => ({ source, package: `${p.name}@${p.version}`, verdict: p.verdict, ...f }))));
  return report;
}

/** Scan what `npm install <specs>` would add, including the packages those depend on. */
export async function scanSpecs(specs, opts) {
  const dependencies = {}, problems = [];
  for (const s of specs) {
    const p = parseSpec(s);
    if (p.kind === 'registry') dependencies[p.name] = p.range;
    else if (p.kind === 'remote') problems.push(`${s} comes from outside the npm registry, so it was not scanned`);
  }
  const pkgs = Object.keys(dependencies).length ? await resolveTree({ dependencies }) : [];
  const report = await scanPackages(pkgs, opts);
  if (problems.length) { report.problems.push(...problems); report.verdict = worst(report.verdict, 'review'); }
  return report;
}
export { REGISTRY };
