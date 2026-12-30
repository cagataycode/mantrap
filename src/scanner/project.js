// Finds every package that a project would install, from its lock files or, without one, from its own list.
import { readFile } from 'node:fs/promises';
import { join, dirname, resolve } from 'node:path';
import * as lock from './lockfiles.js';
import { resolvePython } from './pypi.js';
import { fromLock, parseSpec, resolveTree } from './registry.js';

const read = (...path) => readFile(join(...path), 'utf8').catch(() => null);
const GROUPS = ['dependencies', 'devDependencies', 'optionalDependencies'];

const NPM_LOCKS = {
  'npm-shrinkwrap.json': (text) => fromLock(JSON.parse(text)), 'package-lock.json': (text) => fromLock(JSON.parse(text)),
  'pnpm-lock.yaml': lock.fromPnpm, 'yarn.lock': lock.fromYarn, 'bun.lock': lock.fromBun,
};
const PYTHON_LOCKS = { 'poetry.lock': lock.fromPythonLock, 'uv.lock': lock.fromPythonLock, 'pdm.lock': lock.fromPythonLock, 'pylock.toml': lock.fromPythonLock, 'Pipfile.lock': lock.fromPipfile };

/** Read every lock file of a kind. A file that can't be read is a problem, not a reason to stop. */
async function readLocks(dir, readers, use) {
  let found = 0;
  const problems = [];
  for (const [file, reader] of Object.entries(readers)) {
    const text = await read(dir, file);
    if (text === null) continue;
    found++;
    try { use(reader, text, file); } catch (e) { problems.push(`${file} could not be read: ${e.message}`); }
  }
  return { found, problems };
}

async function npmPackages(dir) {
  const manifestText = await read(dir, 'package.json'), manifest = manifestText ? JSON.parse(manifestText) : {};
  const direct = new Set(GROUPS.flatMap((g) => Object.keys(manifest[g] ?? {})));
  const packages = [], notes = [];
  const { found, problems } = await readLocks(dir, NPM_LOCKS, (reader, text) => packages.push(...reader(text, direct)));
  if (!found && await read(dir, 'bun.lockb') !== null) problems.push('bun.lockb is not a text file, so it was not read. `bun install --save-text-lockfile` writes one that can be scanned');
  if (found || !manifestText) return { packages, problems, notes };
  const keep = {}, outside = [];
  for (const g of GROUPS) {
    keep[g] = Object.fromEntries(Object.entries(manifest[g] ?? {}).filter(([name, range]) => {
      const { kind } = parseSpec(`${name}@${range}`);
      if (kind === 'remote') outside.push(name);
      return kind === 'registry';
    }));
  }
  if (outside.length) problems.push(`not scanned, because they come from outside npm: ${outside.join(', ')}`);
  packages.push(...await resolveTree(keep));
  notes.push('There is no lock file, so the versions scanned are the ones npm would pick today.');
  return { packages, problems, notes };
}

/** The packages that requirement files ask for, with the files those include. */
export async function fromRequirementFiles(files) {
  const queue = files.map((f) => resolve(f)), seen = new Set(), requirements = [], outside = [], problems = [];
  while (queue.length && seen.size < 50) {
    const file = queue.shift();
    if (seen.has(file)) continue;
    seen.add(file);
    const text = await read(file);
    if (text === null) { problems.push(`${file} could not be read`); continue; }
    const r = lock.fromRequirements(text);
    requirements.push(...r.requirements); outside.push(...r.outside); queue.push(...r.includes.map((f) => resolve(dirname(file), f)));
  }
  return { requirements, problems: [...problems, ...outsidePypi(outside)] };
}
const outsidePypi = (list) => (list.length ? [`not scanned, because they come from outside PyPI: ${list.join(', ')}`] : []);

async function pythonPackages(dir) {
  const packages = [], outside = [], notes = [];
  const { found, problems } = await readLocks(dir, PYTHON_LOCKS, (reader, text) => { const r = reader(text); packages.push(...r.packages); outside.push(...r.outside); });
  problems.push(...outsidePypi(outside));
  // requirements.txt is often a list of its own next to a lock file, so it is always read.
  const list = await read(dir, 'requirements.txt') === null ? { requirements: [], problems: [] } : await fromRequirementFiles([join(dir, 'requirements.txt')]);
  const own = found ? [] : lock.fromPyproject(await read(dir, 'pyproject.toml') ?? '');
  const wanted = [...list.requirements, ...own];
  problems.push(...list.problems);
  if (wanted.length) {
    const r = await resolvePython(wanted);
    packages.push(...r.packages); problems.push(...r.problems);
    if (wanted.some((w) => !/^={2,3}[^*]+$/.test(w.range))) notes.push('Some Python requirements name no exact version, so the newest version that fits was scanned.');
  }
  return { packages, problems, notes };
}

/** Each package once. A package that anything asks for directly stays direct. */
function unique(packages) {
  const seen = new Map();
  for (const p of packages) {
    const id = [p.ecosystem, p.name, p.version, p.resolved, p.claims].join(' '), old = seen.get(id);
    seen.set(id, old ? { ...old, integrity: old.integrity ?? p.integrity, direct: old.direct || p.direct } : p);
  }
  return [...seen.values()];
}

/** {packages, problems, notes} for a project. `only` limits it to "npm" or "pypi". */
export async function projectPackages(dir, only) {
  const parts = await Promise.all([only !== 'pypi' && npmPackages(dir), only !== 'npm' && pythonPackages(dir)].filter(Boolean));
  const all = (k) => parts.flatMap((p) => p[k]);
  return { packages: unique(all('packages')), problems: all('problems'), notes: all('notes') };
}
