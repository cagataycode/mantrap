// Scans a list of packages: malware list, fixed rules, publishing history, then Jev.
import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { advisories, fetchPackage, fromLock, packument, parseSpec, REGISTRY, resolveTree } from './registry.js';
import { lookUp, match } from './openssf.js';
import { applies } from './versions.js';
import { inspectPackage } from './package-rules.js';
import { easePreinstall, inspectHistory } from './history-rules.js';
import { jevState, viewFor } from './jev-view.js';
import { ruleVerdict, withJev, worst } from './verdict.js';
import { ask, backend, jevError, PACKAGE_QUESTIONS } from '../shared/jev.js';
import { readJson, writeJson, record } from '../shared/store.js';
import { visible } from '../shared/text.js';

const RULES = 8; // raise when the rules change, so old cached results are not reused

async function contents(pkg) {
  const key = createHash('sha256').update(`${RULES}|${pkg.name}|${pkg.version}|${pkg.integrity}`).digest('hex');
  const hit = readJson('cache', `${key}.json`);
  if (hit) return hit;
  const tar = await fetchPackage(pkg);
  const r = inspectPackage(pkg, tar);
  const result = { findings: r.findings, view: { ...viewFor(tar, r), own: r.findings } };
  writeJson(result, 'cache', `${key}.json`);
  return result;
}

/** Jev's answer for one package, kept so the same version is only sent once per model. */
async function jevScore(pkg, { own, ...view }) {
  const key = createHash('sha256').update(`${RULES}|${backend().model}|${pkg.name}|${pkg.version}|${pkg.integrity}`).digest('hex');
  const hit = readJson('jev', `${key}.json`);
  if (hit) return hit.malicious;
  const p = await ask(jevState(pkg, view, own), PACKAGE_QUESTIONS);
  if (!p) return null;
  writeJson({ malicious: p.malicious, model: p.model }, 'jev', `${key}.json`);
  return p.malicious;
}

// npm marks malware with CWE-506. Titles are only a fallback: "via a malicious certificate" describes an ordinary bug.
const isMalware = (a) => a.cwe?.includes('CWE-506') || /^(?:embedded )?(?:malware|malicious (?:code|packages?|versions?)) in\b|\b(?:is|contains) malware\b/i.test(a.title);

async function scanOne(pkg, { known, openssf, jev, alone }) {
  const out = { name: pkg.name, version: pkg.version, direct: Boolean(pkg.direct), verdict: 'ok', findings: [] };
  const listed = known && Object.hasOwn(known, pkg.name) ? known[pkg.name] : [];
  const bad = listed.filter((a) => (alone || applies(a.vulnerable_versions, pkg.version)) && isMalware(a));
  if (bad.length) out.findings.push({ level: 'block', id: 'known-malware', message: `listed as malware: ${bad[0].title}`, url: bad[0].url });
  // A hit on OpenSSF's list alone only asks: it has wrongly listed releases of puppeteer and astro.
  // It covers the public registry, so a private package with the same name is not a match.
  else if (!pkg.resolved || pkg.resolved.startsWith(`${REGISTRY}/`)) {
    const hit = match(openssf?.get(pkg.name), pkg.version);
    if (hit) out.findings.push({ level: 'high', id: 'openssf-malware', message: `on OpenSSF's malware list but not on npm's. That list is sometimes wrong, so read https://osv.dev/vulnerability/${hit.id}`, url: `https://osv.dev/vulnerability/${hit.id}` });
  }
  if (pkg.claims) out.findings.push({ level: 'high', id: 'lock-mismatch', message: `the lock file calls this ${visible(pkg.claims)}, but its download address does not match that` });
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
      easePreinstall(out.findings, pkg, doc);
      // A near-copy of a popular name is worth a question when the package has little history of its own.
      const twin = out.findings.find((f) => f.id === 'lookalike');
      if (twin && pkg.direct && Object.keys(doc.versions).length <= 15) twin.level = 'high';
    }
    catch { out.findings.push({ level: 'info', id: 'no-history', message: 'publishing history could not be read' }); }
  }
  out.verdict = ruleVerdict(out.findings);
  if (jev && view && Object.keys(view.excerpts).length + Object.keys(view.install_scripts).length) {
    out.jev = await jevScore(pkg, view);
    out.verdict = withJev(out.verdict, out.findings, out.jev, pkg.direct);
  }
  return out;
}

export async function scanPackages(pkgs, { jev = Boolean(backend()), limit = 1500, source = 'scan' } = {}) {
  const report = { verdict: 'ok', packages: [], problems: [], jev };
  if (pkgs.length > limit) report.problems.push(`only the first ${limit} of ${pkgs.length} packages were scanned`);
  const todo = pkgs.slice(0, limit);
  const [known, openssf] = await Promise.all([advisories(todo).catch(() => null), lookUp(todo)]);
  if (!known) report.problems.push("npm's malware list could not be reached");
  if (openssf.problem) report.problems.push(openssf.problem);
  const count = {};
  for (const p of todo) count[p.name] = (count[p.name] ?? 0) + 1;
  const queue = [...todo];
  await Promise.all(Array.from({ length: 12 }, async () => {
    while (queue.length) { const p = queue.shift(); report.packages.push(await scanOne(p, { known, openssf: openssf.hits, jev, alone: count[p.name] === 1 })); }
  }));
  for (const p of report.packages) report.verdict = worst(report.verdict, p.verdict);
  if (report.problems.length) report.verdict = worst(report.verdict, 'review');
  const silent = report.packages.filter((p) => p.jev === null).length;
  const notes = [openssf.note, silent && `Jev did not answer for ${silent} packages (${jevError.last}), so those were checked with fixed rules only.`].filter(Boolean);
  if (notes.length) report.note = notes.join(' ');
  record(report.packages.flatMap((p) => p.findings.map((f) => ({ source, package: `${p.name}@${p.version}`, verdict: p.verdict, ...f }))));
  return report;
}

/** Scan what `npm install <specs>` would add, including the packages those depend on. */
export async function scanSpecs(specs, opts) {
  const dependencies = {}, problems = [];
  for (const s of specs) {
    const p = parseSpec(s);
    if (p.kind === 'registry') dependencies[p.alias ?? p.name] = p.alias ? `npm:${p.name}@${p.range}` : p.range;
    else if (p.kind === 'remote') problems.push(`${s} comes from outside the npm registry, so it was not scanned`);
  }
  const pkgs = Object.keys(dependencies).length ? await resolveTree({ dependencies }) : [];
  const report = await scanPackages(pkgs, opts);
  if (problems.length) { report.problems.push(...problems); report.verdict = worst(report.verdict, 'review'); }
  return report;
}

/** Scan everything a project's lock file or package.json would install. */
export async function scanProject(dir, opts) {
  const lockText = await readFile(join(dir, 'package-lock.json'), 'utf8').catch(() => null);
  if (lockText) return scanPackages(fromLock(JSON.parse(lockText)), opts);
  const m = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8'));
  const keep = {}, skipped = [];
  for (const k of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    keep[k] = Object.fromEntries(Object.entries(m[k] ?? {}).filter(([n, r]) => {
      const kind = parseSpec(`${n}@${r}`).kind;
      if (kind === 'remote') skipped.push(n);
      return kind === 'registry';
    }));
  }
  const report = await scanPackages(await resolveTree(keep), opts);
  report.note = [report.note, 'No package-lock.json, so the versions scanned are the ones npm would pick today.'].filter(Boolean).join(' ');
  if (skipped.length) { report.problems.push(`not scanned, because they come from outside npm: ${skipped.join(', ')}`); if (report.verdict === 'ok') report.verdict = 'review'; }
  return report;
}
