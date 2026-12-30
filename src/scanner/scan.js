// Scans a list of packages: malware list, fixed rules, publishing history, then Jev.
import { createHash } from 'node:crypto';
import { advisories, complete, fetchPackage, packument, parseSpec, REGISTRY, resolveTree } from './registry.js';
import { fetchPython, project, pythonHistory, resolvePython } from './pypi.js';
import { parseRequirement } from './python-versions.js';
import { fromRequirementFiles, projectPackages } from './project.js';
import { lookUp, onList } from './openssf.js';
import { applies } from './versions.js';
import { inspectPackage } from './package-rules.js';
import { inspectPython } from './python-rules.js';
import { easePreinstall, inspectHistory } from './history-rules.js';
import { jevState, viewFor } from './jev-view.js';
import { ruleVerdict, withJev, worst } from './verdict.js';
import { ask, backend, jevError, PACKAGE_QUESTIONS, PYTHON_QUESTIONS } from '../shared/jev.js';
import { readJson, writeJson, record } from '../shared/store.js';
import { visible } from '../shared/text.js';

const RULES = 10; // raise when the rules change, so old cached results are not reused

// What differs between the registries: reading a package, its rules, its questions for Jev, and its history.
const KINDS = {
  npm: {
    fetch: fetchPackage, inspect: inspectPackage, questions: PACKAGE_QUESTIONS,
    async history(pkg, findings) {
      const doc = await packument(pkg.name);
      findings.push(...inspectHistory(pkg, doc));
      easePreinstall(findings, pkg, doc);
      return Object.keys(doc.versions).length;
    },
  },
  pypi: {
    fetch: fetchPython, inspect: inspectPython, questions: PYTHON_QUESTIONS,
    async history(pkg, findings) {
      const doc = await project(pkg.name);
      findings.push(...pythonHistory(pkg, doc));
      return Object.keys(doc.releases).length;
    },
  },
};
const kindOf = (pkg) => KINDS[pkg.ecosystem ?? 'npm'];
const cacheKey = (pkg, ...more) => createHash('sha256').update([RULES, ...more, pkg.ecosystem ?? 'npm', pkg.name, pkg.version, pkg.integrity].join('|')).digest('hex');

async function contents(pkg) {
  const key = cacheKey(pkg);
  const hit = readJson('cache', `${key}.json`);
  if (hit) return hit;
  const { fetch: read, inspect } = kindOf(pkg);
  const files = await read(pkg), r = inspect(pkg, files);
  const result = { findings: r.findings, view: { ...viewFor(files, r), own: r.findings } };
  writeJson(result, 'cache', `${key}.json`);
  return result;
}

/** Jev's answer for one package, kept so the same version is only sent once per model. */
async function jevScore(pkg, { own, ...view }) {
  const key = cacheKey(pkg, backend().model);
  const hit = readJson('jev', `${key}.json`);
  if (hit) return hit.malicious;
  const p = await ask(jevState(pkg, view, own), kindOf(pkg).questions);
  if (!p) return null;
  writeJson({ malicious: p.malicious, model: p.model }, 'jev', `${key}.json`);
  return p.malicious;
}

// npm marks malware with CWE-506. Titles are only a fallback: "via a malicious certificate" describes an ordinary bug.
const isMalware = (a) => a.cwe?.includes('CWE-506') || /^(?:embedded )?(?:malware|malicious (?:code|packages?|versions?)) in\b|\b(?:is|contains) malware\b/i.test(a.title);

async function scanOne(pkg, { known, openssf, jev, alone }) {
  const python = pkg.ecosystem === 'pypi';
  const out = { ...(python && { ecosystem: 'pypi' }), name: pkg.name, version: pkg.version, direct: Boolean(pkg.direct), verdict: 'ok', findings: [] };
  const listed = !python && known && Object.hasOwn(known, pkg.name) ? known[pkg.name] : [];
  const bad = listed.filter((a) => (alone || applies(a.vulnerable_versions, pkg.version)) && isMalware(a));
  if (bad.length) out.findings.push({ level: 'block', id: 'known-malware', message: `listed as malware: ${bad[0].title}`, url: bad[0].url });
  // A hit on OpenSSF's list alone only asks: it has wrongly listed releases of puppeteer and astro.
  // It covers the public registry, so a private package with the same name is not a match.
  else if (!pkg.resolved || pkg.resolved.startsWith(`${REGISTRY}/`)) {
    const hit = onList(openssf, pkg);
    if (hit) out.findings.push({ level: 'high', id: 'openssf-malware', message: `on OpenSSF's malware list${python ? '' : " but not on npm's"}. That list is sometimes wrong, so read https://osv.dev/vulnerability/${hit.id}`, url: `https://osv.dev/vulnerability/${hit.id}` });
  }
  if (pkg.claims) out.findings.push({ level: 'high', id: 'lock-mismatch', message: `the lock file calls this ${visible(pkg.claims)}, but its download address does not match that` });
  if (/^9{2,}\./.test(pkg.version)) out.findings.push({ level: 'medium', id: 'odd-version', message: 'a version number like this is often used to get a fake package picked over a private one with the same name' });
  let view;
  try {
    if (!python) pkg = await complete(pkg);
    const c = await contents(pkg);
    out.findings.push(...c.findings);
    view = c.view;
  } catch (e) { out.findings.push({ level: 'high', id: 'not-scanned', message: `could not be scanned: ${e.message}` }); }
  // Publishing history is a large download, so fetch it only where it can change the answer.
  if (pkg.direct || out.findings.some((f) => f.level !== 'info' || f.id === 'install-script')) {
    try {
      const releases = await kindOf(pkg).history(pkg, out.findings);
      // A near-copy of a popular name is worth a question when the package has little history of its own.
      const twin = out.findings.find((f) => f.id === 'lookalike');
      if (twin && pkg.direct && releases <= 15) twin.level = 'high';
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
  const npm = todo.filter((p) => p.ecosystem !== 'pypi');
  const [known, openssf] = await Promise.all([npm.length ? advisories(npm).catch(() => null) : {}, lookUp(todo)]);
  if (!known) report.problems.push("npm's malware list could not be reached");
  if (openssf.problem) report.problems.push(openssf.problem);
  const count = {};
  for (const p of npm) count[p.name] = (count[p.name] ?? 0) + 1;
  const queue = [...todo];
  await Promise.all(Array.from({ length: 12 }, async () => {
    while (queue.length) { const p = queue.shift(); report.packages.push(await scanOne(p, { known, openssf: openssf.hits, jev, alone: count[p.name] === 1 })); }
  }));
  for (const p of report.packages) report.verdict = worst(report.verdict, p.verdict);
  if (report.problems.length) report.verdict = worst(report.verdict, 'review');
  const silent = report.packages.filter((p) => p.jev === null).length;
  const notes = [openssf.note, silent && `Jev did not answer for ${silent} packages (${jevError.last}), so those were checked with fixed rules only.`].filter(Boolean);
  if (notes.length) report.note = notes.join(' ');
  record(report.packages.flatMap((p) => p.findings.map((f) => ({ source, package: `${p.ecosystem ? `${p.ecosystem}:` : ''}${p.name}@${p.version}`, verdict: p.verdict, ...f }))));
  return report;
}

/** Add what was found while listing the packages to the report on them. */
async function scanList({ packages, problems, notes = [] }, opts) {
  const report = await scanPackages(packages, opts);
  if (problems.length) { report.problems.push(...problems); report.verdict = worst(report.verdict, 'review'); }
  report.note = [report.note, ...notes].filter(Boolean).join(' ') || undefined;
  return report;
}

/** Scan what installing these would add, with everything they depend on. "pypi:name" is a Python package. */
export async function scanSpecs(specs, opts) {
  const dependencies = {}, problems = [], requirements = [], packages = [];
  for (const s of specs) {
    const python = s.startsWith('pypi:'), p = python ? parseRequirement(s.slice(5)) : parseSpec(s);
    if (p.kind === 'remote') problems.push(`${python ? s.slice(5) : s} comes from outside ${python ? 'PyPI' : 'the npm registry'}, so it was not scanned`);
    else if (p.kind === 'registry' && python) requirements.push(p);
    else if (p.kind === 'registry') dependencies[p.alias ?? p.name] = p.alias ? `npm:${p.name}@${p.range}` : p.range;
  }
  if (Object.keys(dependencies).length) packages.push(...await resolveTree({ dependencies }));
  if (requirements.length) { const r = await resolvePython(requirements); packages.push(...r.packages); problems.push(...r.problems); }
  return scanList({ packages, problems }, opts);
}

/** Scan everything that a project's lock files or its own package lists would install. */
export const scanProject = async (dir, { only, ...opts } = {}) => scanList(await projectPackages(dir, only), opts);

/** Scan what Python requirement files ask for. */
export async function scanRequirements(files, opts) {
  const list = await fromRequirementFiles(files), r = await resolvePython(list.requirements);
  return scanList({ packages: r.packages, problems: [...list.problems, ...r.problems] }, opts);
}
