// Python version numbers and requirements, as far as picking a version needs them (PEP 440 and PEP 508).

/** One name for every spelling: Foo.Bar_baz is foo-bar-baz. */
export const normalize = (name) => name.toLowerCase().replace(/[-_.]+/g, '-');

const STAGE = { dev: -4, a: -3, alpha: -3, b: -2, beta: -2, c: -1, rc: -1, pre: -1, preview: -1 };
const VERSION = /^v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d*))?(?:-(\d+)|[-_.]?(?:post|rev|r)[-_.]?(\d*))?(?:[-_.]?dev[-_.]?(\d*))?(?:\+[\w.-]+)?$/i;

/** Numbers that sort like the versions do, or null when this is not a version. */
function parse(text) {
  const m = VERSION.exec(text.trim());
  if (!m) return null;
  const [, epoch = 0, main, stage, stageNumber, dash, post, dev] = m;
  const isPost = dash !== undefined || post !== undefined, isDev = dev !== undefined;
  const early = stage ? STAGE[stage.toLowerCase()] : isDev && !isPost ? STAGE.dev : 0;
  return { main: main.split('.').map(Number), early: early < 0, rest: [early, Number(stageNumber || 0), isPost ? Number(dash ?? post ?? 0) + 1 : 0, isDev ? Number(dev || 0) - 1e9 : 0], epoch: Number(epoch) };
}

export const isEarly = (version) => parse(version)?.early ?? true;

export function compare(a, b) {
  const x = parse(a), y = parse(b);
  if (!x || !y) return x ? 1 : y ? -1 : 0;
  if (x.epoch !== y.epoch) return x.epoch - y.epoch;
  for (let i = 0; i < Math.max(x.main.length, y.main.length); i++) if ((x.main[i] ?? 0) !== (y.main[i] ?? 0)) return (x.main[i] ?? 0) - (y.main[i] ?? 0);
  for (let i = 0; i < 4; i++) if (x.rest[i] !== y.rest[i]) return x.rest[i] - y.rest[i];
  return 0;
}

const startsWith = (version, prefix) => { const x = parse(version)?.main ?? [], y = prefix.split('.').map(Number); return y.every((n, i) => (x[i] ?? 0) === n); };

/** Does this version fit a list such as ">=1.2,<2,!=1.5.*"? */
export function fits(version, range) {
  return range.split(',').map((s) => s.trim()).filter(Boolean).every((part) => {
    const [, op, v] = /^(===|==|~=|!=|<=|>=|<|>)?\s*(.+)$/.exec(part);
    if (v.endsWith('.*')) return startsWith(version, v.slice(0, -2)) === (op !== '!=');
    const c = compare(version, v);
    if (op === '~=') return c >= 0 && startsWith(version, v.split('.').slice(0, -1).join('.'));
    return { '<': c < 0, '<=': c <= 0, '>': c > 0, '>=': c >= 0, '!=': c !== 0 }[op] ?? c === 0;
  });
}

/** Split "name[extra]>=1,<2 ; marker" into parts, and say where pip would get it from. */
export function parseRequirement(text) {
  const spec = text.trim();
  if (/^(?:\.{0,2}\/|~\/|file:|\.$)/.test(spec)) return { spec, kind: 'local' };
  const m = /^([A-Za-z0-9](?:[\w.-]*[A-Za-z0-9])?)\s*(?:\[([^\]]*)\])?\s*(@.*|\(?[<>=!~][^;]*)?(?:;(.*))?$/s.exec(spec);
  if (!m) return { spec, kind: /^(?:git\+|https?:|ssh:|hg\+|svn\+)/.test(spec) ? 'remote' : 'local' };
  const [, name, extras = '', range = '', marker = ''] = m;
  if (range.startsWith('@')) return { spec, name: normalize(name), kind: /^@\s*file:/.test(range) ? 'local' : 'remote', marker };
  return { spec, name: normalize(name), extras: extras.split(',').map((e) => e.trim()).filter(Boolean), range: range.replace(/[()\s]/g, ''), marker: marker.trim(), kind: 'registry' };
}
