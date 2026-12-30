// Reads the version ranges that malware lists use.

/** Numbers, and the parts after "-" that mark an early release. Build details after "+" don't count. */
function parse(version) {
  const [, main, , early] = /^([^-+]*)(-([^+]*))?/.exec(version);
  return { main: main.split('.').map(Number), early: early?.split('.') ?? [] };
}

/** Compare two versions the way npm does. */
function compare(a, b) {
  const x = parse(a), y = parse(b);
  for (let i = 0; i < 3; i++) if ((x.main[i] ?? 0) !== (y.main[i] ?? 0)) return (x.main[i] ?? 0) - (y.main[i] ?? 0);
  if (!x.early.length || !y.early.length) return y.early.length - x.early.length;
  for (let i = 0; i < Math.max(x.early.length, y.early.length); i++) {
    const p = x.early[i], q = y.early[i];
    if (p === q) continue;
    if (p === undefined || q === undefined) return p === undefined ? -1 : 1;
    const m = /^\d+$/.test(p), n = /^\d+$/.test(q);
    if (m && n) return p - q;
    return m !== n ? (m ? -1 : 1) : p < q ? -1 : 1;
  }
  return 0;
}

/** Does an advisory range cover this version? When the range is too unusual to read, assume that it does. */
export function applies(range, version) {
  if (typeof range !== 'string') return true;
  return range.split('||').some((part) => {
    const tests = [...part.replace(/([<>=]+)\s+/g, '$1').trim().matchAll(/\S+/g)].map(([t]) => /^(<=|>=|<|>|=)?v?(\d+(?:\.\d+)*(?:-[\w.-]+)?(?:\+[\w.-]+)?)$/.exec(t));
    if (tests.some((t) => !t)) return true;
    return tests.every(([, op = '=', v]) => { const c = compare(version, v); return { '<': c < 0, '<=': c <= 0, '>': c > 0, '>=': c >= 0, '=': c === 0 }[op]; });
  });
}
