// Python packages from PyPI. Nothing is installed and no package code runs, not even to read its dependencies.
import { createHash } from 'node:crypto';
import { get, MAX_DOWNLOAD } from './download.js';
import { compare, fits, isEarly, normalize, parseRequirement } from './python-versions.js';
import { readTarball } from './tar.js';
import { readZip } from './zip.js';

const PYPI = 'https://pypi.org/pypi', FILES = 'https://files.pythonhosted.org/';
const MAX_PACKAGES = 400; // when following dependencies

const cached = (load) => { const seen = new Map(); return (...key) => { const k = key.join(' '); if (!seen.has(k)) seen.set(k, load(...key)); return seen.get(k); }; };
export const project = cached(async (name) => (await get(`${PYPI}/${encodeURIComponent(name)}/json`)).json());
const release = cached(async (name, version) => (await get(`${PYPI}/${encodeURIComponent(name)}/${encodeURIComponent(version)}/json`)).json());

/** The wheel that this machine is most likely to install. */
function likelyWheel(wheels) {
  const system = { darwin: /macosx/, linux: /linux/, win32: /win/ }[process.platform], cpu = { arm64: /arm64|aarch64|universal2/, x64: /x86_64|amd64|universal2/ }[process.arch];
  const rank = (f) => (f.filename.endsWith('-any.whl') ? 4 : 0) + (system?.test(f.filename) ? 2 : 0) + (cpu?.test(f.filename) ? 1 : 0);
  return [...wheels].sort((a, b) => rank(b) - rank(a) || a.size - b.size)[0];
}

async function read(file) {
  if (!file.url.startsWith(FILES)) throw new Error('not hosted on PyPI');
  if (file.size > MAX_DOWNLOAD) throw new Error('package is too large to scan');
  const data = Buffer.from(await (await get(file.url)).arrayBuffer());
  if (createHash('sha256').update(data).digest('hex') !== file.digests.sha256) throw new Error('checksum mismatch');
  if (/\.(?:whl|zip|egg)$/.test(file.filename)) return readZip(data);
  if (/\.(?:tar\.gz|tgz)$/.test(file.filename)) return readTarball(data);
  throw new Error(`${file.filename} is packed in a way that is not supported`);
}

/** The files of a release: its source, and those files of its wheel that differ, under wheel/. */
export async function fetchPython({ name, version }) {
  const { urls } = await release(name, version);
  const source = urls.find((f) => f.packagetype === 'sdist'), wheel = likelyWheel(urls.filter((f) => f.packagetype === 'bdist_wheel'));
  if (!source && !wheel) throw new Error('the release holds no files that this scanner reads');
  const [a, b] = await Promise.all([source, wheel].map((f) => f && read(f)));
  // A zip source keeps its first folder, which a tar source has already lost.
  const files = new Map([...a?.files ?? []].map(([path, data]) => [/\.zip$/.test(source.filename) ? path.split('/').slice(1).join('/') : path, data]));
  const known = new Set([...files.values()].map((d) => createHash('sha1').update(d).digest('hex')));
  for (const [path, data] of b?.files ?? []) if (!known.has(createHash('sha1').update(data).digest('hex'))) files.set(source ? `wheel/${path}` : path, data);
  return { files, links: [...a?.links ?? [], ...b?.links ?? []] };
}

async function pick({ name, range }) {
  const { releases, info } = await project(name);
  const usable = Object.keys(releases).filter((v) => releases[v].some((f) => !f.yanked) && (!range || fits(v, range)));
  const newest = (list) => list.sort(compare).at(-1);
  const version = newest(usable.filter((v) => !isEarly(v))) ?? newest(usable) ?? (range ? undefined : info.version);
  if (!version) throw new Error(`PyPI has no version of ${name} that fits ${range}`);
  return version;
}

/** The packages that pip would install for these requirements. It takes the newest version that fits, and does not solve conflicts. */
export async function resolvePython(requirements) {
  const found = new Map(), problems = [];
  let level = requirements.map((r) => ({ ...r, direct: true }));
  while (level.length && found.size < MAX_PACKAGES) {
    const next = [];
    await Promise.all(level.map(async (r) => {
      const id = `${r.name} ${(r.extras ?? []).join()}`;
      if (found.has(id)) return;
      found.set(id, null); // before the first wait, so no package is read twice
      try {
        const version = await pick(r);
        found.set(id, { ecosystem: 'pypi', name: r.name, version, direct: Boolean(r.direct) });
        for (const text of (await release(r.name, version)).info.requires_dist ?? []) {
          const d = parseRequirement(text), extra = /\bextra\s*==\s*['"]([^'"]+)['"]/.exec(d.marker ?? '')?.[1];
          if (d.kind === 'registry' && (!extra || (r.extras ?? []).some((e) => normalize(e) === normalize(extra)))) next.push(d);
        }
      } catch (e) { problems.push(`${r.name} could not be looked up on PyPI: ${e.message}`); }
    }));
    level = next;
  }
  const unique = new Map();
  for (const p of found.values()) if (p) { const id = `${p.name}@${p.version}`; unique.set(id, { ...p, direct: p.direct || Boolean(unique.get(id)?.direct) }); }
  return { packages: [...unique.values()], problems };
}

/** Rules that need the publishing history. */
export function pythonHistory({ version }, { releases }, now = Date.now()) {
  const out = [], times = Object.values(releases).flat().map((f) => Date.parse(f.upload_time_iso_8601)).filter(Boolean);
  const time = Math.min(...(releases[version] ?? []).map((f) => Date.parse(f.upload_time_iso_8601)));
  if (!Number.isFinite(time)) return out;
  const hours = (now - time) / 3.6e6, days = (now - Math.min(...times)) / 864e5;
  if (hours < 72) out.push({ level: 'medium', id: 'new-version', message: `this version is only ${hours < 1 ? 'minutes' : `${Math.round(hours)} hours`} old` });
  if (days < 30) out.push({ level: 'medium', id: 'new-package', message: `the package was first published ${Math.max(1, Math.round(days))} days ago` });
  return out;
}
