// Reads the version ranges that malware lists use.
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
