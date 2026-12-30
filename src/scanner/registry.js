import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtemp, writeFile, readFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { get, MAX_DOWNLOAD } from './download.js';
import { readTarball } from './tar.js';

export const REGISTRY = 'https://registry.npmjs.org';

/** Split "name@range" into parts, and say whether npm would fetch it from the registry. */
export function parseSpec(spec) {
  const m = /^(@[a-z0-9~][\w.~-]*\/[\w.~-]+|[a-z0-9~][\w.~-]*)(?:@(.*))?$/i.exec(spec);
  if (!m) return { spec, kind: /^(\.{0,2}\/|~\/|file:)/.test(spec) ? 'local' : 'remote' };
  let [, name, range = 'latest'] = m;
  if (range.startsWith('npm:')) return { ...parseSpec(range.slice(4)), alias: name };
  if (/^(file:|link:|workspace:|\.{0,2}\/)/.test(range)) return { spec, name, kind: 'local' };
  if (/[:/]/.test(range)) return { spec, name, kind: 'remote' };
  return { spec, name, range: range || 'latest', kind: 'registry' };
}

export const packument = async (name) =>
  (await get(`${REGISTRY}/${name.replace('/', '%2f')}`)).json();

export async function fetchPackage({ resolved, integrity }) {
  if (!resolved?.startsWith(`${REGISTRY}/`)) throw new Error(`not hosted on the npm registry: ${resolved}`);
  if (!integrity) throw new Error('the registry gave no checksum');
  const res = await get(resolved);
  if (Number(res.headers.get('content-length')) > MAX_DOWNLOAD) throw new Error('package is too large to scan');
  const gz = Buffer.from(await res.arrayBuffer());
  if (gz.length > MAX_DOWNLOAD) throw new Error('package is too large to scan');
  const ok = integrity.split(/\s+/).some((part) => {
    const i = part.indexOf('-');
    const alg = part.slice(0, i);
    return ['sha512', 'sha384', 'sha256', 'sha1'].includes(alg)
      && createHash(alg).update(gz).digest('base64') === part.slice(i + 1);
  });
  if (!ok) throw new Error('checksum mismatch');
  return readTarball(gz);
}

/** The package that a registry address really downloads, whatever the lock file calls it. */
function fromUrl(resolved) {
  if (!resolved?.startsWith(`${REGISTRY}/`)) return null;
  try {
    const [, name, file] = /^\/((?:@[^/]+\/)?[^/@]+)\/-\/([^/]+)\.tgz$/.exec(decodeURIComponent(new URL(resolved).pathname));
    const base = `${name.split('/').pop()}-`;
    return { name, version: file.startsWith(base) ? file.slice(base.length) : undefined };
  } catch { return {}; }
}

/** What a lock file entry really installs. `claims` is what the file calls it, when its address says something else. */
export function identify(listed, listedVersion, resolved) {
  const real = fromUrl(resolved);
  const name = real?.name ?? listed, version = real?.version ?? listedVersion;
  const same = !real || (name === listed && real.name && version === listedVersion?.split('+')[0]);
  return { name, version, ...(!same && { claims: `${listed}@${listedVersion}` }) };
}

/** Add the address and checksum that a lock file left out. */
export async function complete(pkg) {
  if (pkg.integrity || !pkg.resolved?.startsWith(`${REGISTRY}/`)) return pkg;
  const { dist } = await (await get(`${REGISTRY}/${pkg.name.replace('/', '%2f')}/${encodeURIComponent(pkg.version)}`)).json();
  return { ...pkg, resolved: dist.tarball, integrity: dist.integrity ?? `sha1-${Buffer.from(dist.shasum, 'hex').toString('base64')}` };
}

/** Every package in a package-lock.json, as {name, version, resolved, integrity, direct}. */
export function fromLock(lock) {
  if (!lock.packages) throw new Error('package-lock.json is too old to read (needs version 2 or 3)');
  const root = lock.packages[''] ?? {};
  const direct = new Set(Object.keys({ ...root.dependencies, ...root.devDependencies, ...root.optionalDependencies }));
  const seen = new Map();
  for (const [path, p] of Object.entries(lock.packages)) {
    if (!path.includes('node_modules/') || p.link || p.inBundle) continue;
    const key = path.slice(path.lastIndexOf('node_modules/') + 13);
    const what = identify(p.name ?? key, p.version, p.resolved);
    const id = [what.name, what.version, p.resolved, p.integrity, what.claims].join(' ');
    if (!seen.has(id)) {
      seen.set(id, {
        ...what, resolved: p.resolved, integrity: p.integrity,
        direct: path === `node_modules/${key}` && direct.has(key),
      });
    }
  }
  return [...seen.values()];
}

/** Ask npm which versions it would install. --ignore-scripts and --package-lock-only mean no package code runs. */
export async function resolveTree(manifest) {
  const dir = await mkdtemp(join(tmpdir(), 'mantrap-'));
  try {
    await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'mantrap-resolve', version: '0.0.0', private: true, ...manifest }));
    await new Promise((ok, fail) => execFile('npm',
      ['install', '--package-lock-only', '--ignore-scripts', '--no-audit', '--no-fund', '--legacy-peer-deps=false', `--registry=${REGISTRY}`],
      { cwd: dir, timeout: 90_000, maxBuffer: 1 << 24 },
      (e, _o, err) => (e ? fail(new Error(`npm could not resolve the packages: ${(err || e.message).replace(/npm error /g, '').trim().slice(0, 300)}`)) : ok())));
    return fromLock(JSON.parse(await readFile(join(dir, 'package-lock.json'), 'utf8')));
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

/** npm's own advisory feed, which also lists packages confirmed as malware. */
export async function advisories(pkgs) {
  const body = {};
  for (const p of pkgs) (body[p.name] ??= []).push(p.version);
  const res = await get(`${REGISTRY}/-/npm/v1/security/advisories/bulk`, {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return res.json();
}
