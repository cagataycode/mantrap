// Finds Python package installs in one command, for pip, uv, pipx, Poetry, PDM and Pipenv.

const OFFICIAL = /^https:\/\/(?:pypi\.org\/simple|download\.pytorch\.org\/whl(?:\/[\w.]+)?)\/?$/;
const VALUE_FLAGS = new Set(['-r', '--requirement', '--requirements', '-c', '--constraint', '-i', '--index-url', '--extra-index-url', '--index', '--default-index', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '--python', '-p', '--platform', '--python-version', '--implementation', '--abi',
  '--cache-dir', '--log', '--proxy', '--timeout', '--retries', '--trusted-host', '--group', '-G', '--extra', '-E', '--extras', '--optional', '--source', '--directory', '-C', '--project', '--package', '--with', '--from', '--spec', '--with-requirements', '--no-binary', '--only-binary', '--upgrade-strategy', '--config-settings', '--pip-args', '--suffix', '--env-file', '--only', '--without', '-P', '--upgrade-package', '--constraints', '-w', '--with-editable', '--index-strategy', '--link-mode', '--python-preference', '--prerelease', '--resolution']);
const INDEX_FLAGS = ['-i', '--index-url', '--extra-index-url', '--index', '--default-index', '-f', '--find-links'];

/** What each tool's own words mean: add named packages, run a named package, or install the whole project. */
const VERBS = {
  pip: { add: /^(?:install|download|wheel)$/ },
  uv: { add: /^add$/, sync: /^(?:sync|lock)$/ },
  'uv pip': { add: /^install$/, files: /^sync$/ },
  'uv tool': { add: /^install$/, run: /^run$/ },
  uvx: { run: /^/ },
  pipx: { add: /^(?:install|inject)$/, run: /^run$/ },
  poetry: { add: /^add$/, sync: /^(?:install|update|sync|lock)$/ },
  pdm: { add: /^add$/, sync: /^(?:install|update|sync|lock)$/ },
  pipenv: { add: /^install$/, sync: /^(?:install|sync|update|lock)$/ },
};

/** The tool that a command starts, and the words after its name. */
function toolOf([name, ...rest]) {
  if (/^(?:python|py|pypy)[\d.]*$/.test(name)) {
    const m = rest.findIndex((w) => w === '-m' || !w.startsWith('-'));
    return rest[m] === '-m' && rest[m + 1] ? toolOf(rest.slice(m + 1)) : [null, []];
  }
  if (/^pip[\d.]*$/.test(name)) return ['pip', rest];
  return [name, rest];
}

/** Options and other words, apart from each other. A tool that runs a package stops at its name. */
function readWords(words, stops) {
  const flags = {}, names = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (/^\d*>>?|^&>|^</.test(w)) { if (/[<>]$/.test(w)) i++; continue; }
    if (!w.startsWith('-') || w === '-') { names.push(w); if (stops(names)) break; continue; }
    const short = /^-([rcifp])(?!-)(.+)$/.exec(w); // -rrequirements.txt
    const [key, joined] = short && VALUE_FLAGS.has(`-${short[1]}`) ? [`-${short[1]}`, short[2]] : w.split(/=(.*)/s);
    (flags[key] ??= []).push(joined ?? (VALUE_FLAGS.has(key) ? words[++i] ?? '' : true));
  }
  return { flags, names };
}

/** {tool, specs, files, project, ifNew, run, dir, registry}, or null when the command installs nothing. */
export function pythonInstall(words, env = []) {
  let [tool, rest] = toolOf(words);
  if (!VERBS[tool]) return null;
  const runs = (list) => tool === 'uvx' || (/^(?:uv|pipx)$/.test(tool) && (list[0] === 'run' ? list.length > 1 : list[0] === 'tool' && list[1] === 'run' && list.length > 2));
  const { flags, names } = readWords(rest, runs);
  const all = (...keys) => keys.flatMap((k) => flags[k] ?? []).filter((v) => typeof v === 'string' && v);
  if (tool === 'uv' && /^(?:pip|tool)$/.test(names[0])) tool = `uv ${names.shift()}`;
  const verb = tool === 'uvx' ? '' : names.shift() ?? '', is = VERBS[tool];
  const base = { tool, python: true, dir: all('--directory', '--project', '-C')[0] ?? null, run: Boolean(is.run?.test(verb)), files: all('-r', '--requirement', '--requirements', '--with-requirements') };
  if (tool === 'pipenv') base.files = all('-r', '--requirements');
  const fromEnv = env.map((e) => /^(?:PIP|UV)_(?:EXTRA_)?(?:DEFAULT_)?INDEX(?:_URL)?=(.+)$/.exec(e)?.[1]).filter(Boolean);
  base.registry = [...all(...INDEX_FLAGS), ...fromEnv].map((v) => v.replace(/^[\w-]+=(?=https?:)/, '')).find((v) => !OFFICIAL.test(v));
  const python = (list) => list.map((s) => `pypi:${s.replace(/@latest$/, '').replace(/^([\w.-]+(?:\[[^\]]*\])?)@(?=[\d^~])[\^~]?(.*)$/, '$1==$2')}`);

  if (base.run) return { ...base, specs: python([...all('--from', '--spec').slice(0, 1).concat(names.slice(0, 1)).slice(0, 1), ...all('--with').flatMap((w) => w.split(','))]) };
  if (tool === 'uv' && verb === 'run') return { ...base, specs: python(all('--with').flatMap((w) => w.split(','))), project: !flags['--no-project'], ifNew: true };
  if (is.files?.test(verb)) return { ...base, specs: [], files: names };
  if (is.add?.test(verb) && (names.length || base.files.length || flags['-e'] || flags['--editable'])) return { ...base, specs: python(tool === 'pipx' && verb === 'inject' ? names.slice(1) : names) };
  return is.sync?.test(verb) ? { ...base, specs: [], project: true } : null;
}
