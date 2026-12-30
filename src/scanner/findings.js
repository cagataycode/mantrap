// What the npm and the Python rules share: collecting findings and reading files.
import { around, redact, visible } from '../shared/text.js';

/** Returns the list of findings and a function that adds to it. At most five of each kind are kept. */
export function collector() {
  const findings = [];
  const add = (level, id, message, file, text, at) => {
    if (findings.filter((f) => f.id === id).length >= 5) return;
    const f = { level, id, message };
    if (file) f.file = file;
    if (at !== undefined && at >= 0) {
      f.line = text.slice(0, at).split('\n').length;
      f.excerpt = visible(redact(around(text, at)));
    }
    findings.push(f);
  };
  return { findings, add };
}

/** File text. Browsers also run JavaScript saved as UTF-16, which would slip past every pattern if read as UTF-8. */
export function readText(b) {
  if (b[0] === 0xff && b[1] === 0xfe) return b.subarray(2).toString('utf16le');
  if (b.length > 40 && b[1] === 0 && b[3] === 0 && b[5] === 0 && b[7] === 0 && b[0] && b[2]) return b.toString('utf16le');
  return b.toString('utf8');
}

/** The system a ready-made program is for, or null for any other file. */
export function programFor(b) {
  if (b.length < 4) return null;
  const m = b.readUInt32BE(0);
  if (m === 0x7f454c46) return 'Linux';
  if ([0xcffaedfe, 0xcefaedfe, 0xfeedfacf].includes(m) || (m === 0xcafebabe && b.length > 4096)) return 'macOS';
  if (b[0] === 0x4d && b[1] === 0x5a && b.length > 1024) return 'Windows';
  return null;
}

const everywhere = new Map(); // the same pattern, set to find every match
function all(re) {
  if (!everywhere.has(re)) everywhere.set(re, new RegExp(re.source, re.flags.includes('g') ? re.flags : `${re.flags}g`));
  return everywhere.get(re);
}

/**
 * Where `a` stands with `b` at most `distance` characters away, or -1. Looks at every match, so a harmless
 * one near the top of a file can't hide the one that matters.
 */
export function nearby(text, a, b, distance) {
  const others = [];
  for (const m of text.matchAll(all(b))) others.push(m.index);
  if (!others.length) return -1;
  let n = 0;
  for (const { index } of text.matchAll(all(a))) {
    while (n < others.length && others[n] < index - distance) n++;
    if (n === others.length) return -1;
    if (others[n] <= index + distance) return index;
  }
  return -1;
}
