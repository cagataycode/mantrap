// Reads what a project would install from the lock files of npm, pnpm, yarn, bun and the Python tools.
import { identify, REGISTRY } from './registry.js';
import { normalize, parseRequirement } from './python-versions.js';

const NPM_HOSTS = /^https:\/\/registry\.(?:npmjs\.org|yarnpkg\.com)\//;

/** The address of a package on npm. Lock files often leave it out. */
const address = (name, version) => `${REGISTRY}/${name}/-/${name.split('/').pop()}-${version}.tgz`;

/** Split "name@version", where the name may start with an @ of its own. */
function split(id) {
  const at = id.indexOf('@', 1);
  return at === -1 ? [id] : [id.slice(0, at), id.slice(at + 1)];
}

/** One package. A download address or registry other than npm's is kept, so that the scan reports it. */
function npmPackage(name, version, { url, integrity, direct }) {
  const resolved = !url ? address(name, version) : NPM_HOSTS.test(url) ? url.replace(NPM_HOSTS, `${REGISTRY}/`).replace(/#.*$/, '') : url;
  return { ...identify(name, version, resolved), resolved, integrity, direct: Boolean(direct) };
}

/** pnpm-lock.yaml, versions 5 to 9. Only the "packages:" parts are read. A file can hold two documents, each with its own. */
export function fromPnpm(text, direct) {
  const out = [];
  const parts = [...text.matchAll(/^packages:\s*\n([\s\S]*?)(?=^\S|(?![\s\S]))/gm)].map((m) => m[1]);
  for (const block of parts.flatMap((p) => p.split(/\n(?=  \S)/))) {
    const key = /^\s*(?:'([^'\n]+)'|"([^"\n]+)"|([^\s'"][^\n]*?)):\s*$/m.exec(block.split('\n').find((l) => /^  \S/.test(l)) ?? '');
    if (!key) continue;
    const id = (key[1] ?? key[2] ?? key[3]).replace(/^\//, '').replace(/\(.*$/, '');
    const old = /^((?:@[^/]+\/)?[^/@]+)\/(\d[^/_]*)/.exec(id); // version 5: /name/1.0.0_peer@2.0.0
    const [name, version] = old ? old.slice(1) : split(id);
    if (!version) continue;
    const field = (f) => new RegExp(`\\b${f}:\\s*['"]?([^\\s,'"}]+)`).exec(block)?.[1];
    const url = field('tarball') ?? (/^(?:https?:|git)/.test(version) ? version : field('repo'));
    out.push(npmPackage(field('name') && url ? field('name') : name, field('version') && url ? field('version') : version, { url, integrity: field('integrity'), direct: direct.has(name) }));
  }
  return out;
}

/** yarn.lock, in the form of yarn 1 and of the newer versions. */
export function fromYarn(text, direct) {
  const out = [];
  for (const block of text.split(/\n(?=\S)/)) {
    const head = /^("?)([^#\s"][^\n]*?)\1:\s*$/m.exec(block);
    const version = /^  "?version"?:?\s+"?([^"\s]+)"?/m.exec(block)?.[1];
    if (!head || !version || head[2] === '__metadata') continue;
    const [listed, range = ''] = split(head[2].split(/",?\s*"?|,\s*/)[0]);
    const resolution = /^  resolution: "([^"]+)"/m.exec(block)?.[1];
    if (/@(?:workspace|link|portal|file):/.test(resolution ?? `${listed}@${range}`)) continue;
    const old = /^  resolved "([^"]+)"/m.exec(block)?.[1];
    const real = resolution ? split(resolution) : [/^npm:(.+)/.test(range) ? split(range.slice(4))[0] : listed];
    const url = old ?? (resolution && !/^npm:/.test(real[1] ?? '') && !/^patch:/.test(real[1] ?? '') ? real[1] : undefined);
    out.push(npmPackage(real[0], version, { url, integrity: /^  integrity (\S+)/m.exec(block)?.[1], direct: direct.has(listed) }));
  }
  return out;
}

/** bun.lock, which is JSON with commas after the last item. */
export function fromBun(text, direct) {
  const lock = JSON.parse(text.replace(/("(?:[^"\\]|\\.)*(?:"|$))|,(?=\s*[}\]])/g, '$1'));
  return Object.entries(lock.packages ?? {}).flatMap(([key, [id, url, , hash]]) => {
    const [name, version] = split(id);
    if (/^(?:workspace|link|file):/.test(version)) return [];
    const outside = /^(?:https?:|git|github:)/.test(version);
    return [npmPackage(name, version, { url: outside ? version : typeof url === 'string' && url ? url : undefined, integrity: typeof hash === 'string' ? hash : undefined, direct: direct.has(key) })];
  });
}

const python = (name, version) => ({ ecosystem: 'pypi', name: normalize(name), version, direct: false });

/** poetry.lock, uv.lock, pdm.lock and pylock.toml list packages in the same way. */
export function fromPythonLock(text) {
  const packages = [], outside = [];
  for (const block of text.split(/^\[\[(?:package|packages)\]\]\s*$/m).slice(1)) {
    const own = block.split(/^\[/m)[0], field = (f) => new RegExp(`^${f}\\s*=\\s*"([^"]+)"`, 'm').exec(own)?.[1];
    const name = field('name'), version = field('version');
    if (!name || /^source\s*=\s*\{\s*(?:editable|virtual|directory|path)\b/m.test(own)) continue;
    if (/^source\s*=\s*\{\s*(?:git|url)\b/m.test(own) || /^\[package\.source\]\s*\n(?:[^[]*\n)?type\s*=\s*"(?:git|url|legacy)"/m.test(block) || !version) outside.push(name);
    else packages.push(python(name, version));
  }
  return { packages, outside };
}

/** Pipfile.lock */
export function fromPipfile(text) {
  const lock = JSON.parse(text), packages = [], outside = [];
  for (const [name, p] of Object.entries({ ...lock.develop, ...lock.default })) if (p.version) packages.push(python(name, p.version.replace(/^==/, ''))); else outside.push(name);
  return { packages, outside };
}

/** requirements.txt: the requirements, the files it includes, and anything that comes from another place. */
export function fromRequirements(text) {
  const out = { requirements: [], includes: [], outside: [] };
  for (const raw of text.replace(/\\\r?\n/g, ' ').split(/\r?\n/)) {
    const line = raw.replace(/(?:^|\s)#.*$/, '').trim();
    const include = /^(?:-r|--requirement|-c|--constraint)[\s=]+(\S+)/.exec(line);
    if (include) { if (!/^(?:-c|--constraint)/.test(line)) out.includes.push(include[1]); continue; }
    if (/^(?:-i|--index-url|--extra-index-url|-f|--find-links)\b/.test(line)) { if (!/https:\/\/pypi\.org\/simple/.test(line)) out.outside.push(line); continue; }
    if (!line || (line.startsWith('-') && !/^(?:-e|--editable)\s/.test(line))) continue;
    const r = parseRequirement(line.replace(/^(?:-e|--editable)\s+/, '').replace(/\s--(?:hash|config-settings)[\s=].*$/, ''));
    if (r.kind === 'registry') out.requirements.push(r); else if (r.kind === 'remote') out.outside.push(r.spec);
  }
  return out;
}

/** The requirements in pyproject.toml, for the standard form and for Poetry's own. */
export function fromPyproject(text) {
  const list = [], quoted = (s) => [...s.matchAll(/"([^"\n]+)"|'([^'\n]+)'/g)].map((m) => m[1] ?? m[2]);
  for (const table of text.split(/^(?=\[)/m)) {
    const head = /^\[([^\]]+)\]/.exec(table)?.[1] ?? '';
    if (head === 'project') { const m = /^dependencies\s*=\s*\[([\s\S]*?)\][ \t]*(?:#.*)?$/m.exec(table); if (m) list.push(...quoted(m[1])); }
    if (head === 'project.optional-dependencies' || head === 'dependency-groups') for (const m of table.matchAll(/=\s*\[([\s\S]*?)\]\s*$/gm)) list.push(...quoted(m[1]));
    if (/^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/.test(head)) for (const [, name] of table.matchAll(/^([\w.-]+)\s*=/gm)) if (name !== 'python') list.push(name);
  }
  return list.map(parseRequirement).filter((r) => r.kind === 'registry');
}
