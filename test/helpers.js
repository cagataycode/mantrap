import { gzipSync } from 'node:zlib';
export function tarball(files) {
  const blocks = [];
  for (const [name, body] of Object.entries(files)) {
    const data = Buffer.from(body), h = Buffer.alloc(512);
    h.write(`package/${name}`, 0); h.write('0000644\0', 100);
    h.write(data.length.toString(8).padStart(11, '0') + '\0', 124); h.write('0', 156); h.write('ustar\0', 257);
    blocks.push(h, data, Buffer.alloc((512 - (data.length % 512)) % 512));
  }
  return gzipSync(Buffer.concat([...blocks, Buffer.alloc(1024)]));
}

/** A made-up text that a pattern matches. Reads only the parts of regex syntax that our secret formats use. */
export function sampleOf(source, seed = 7) {
  const random = () => (seed = (seed * 48271) % 2147483647) / 2147483647;
  const pick = (list) => list[Math.floor(random() * list.length)];
  const SETS = { d: '0123456789', w: 'abcdefghijkmnpqrstuvwyzABCDEFGHJKLMNPQRSTUVWYZ23456789' };
  let i = 0;
  const set = () => { // after the [
    let chars = '';
    if (source[i] === '^') { while (source[i++] !== ']'); return () => ' '; }
    while (source[i] !== ']') {
      if (source[i] === '\\') { const c = source[i + 1]; i += 2; chars += SETS[c] ?? (/[xnrts]/.test(c) ? '' : c); if (c === 'x') i += 2; continue; }
      if (source[i + 1] === '-' && source[i + 2] !== ']') { for (let c = source.charCodeAt(i); c <= source.charCodeAt(i + 2); c++) chars += String.fromCharCode(c); i += 3; continue; }
      chars += source[i++];
    }
    i++;
    const plain = chars.replace(/[^A-Za-z0-9]/g, '') || chars;
    return () => pick(plain);
  };
  const any = () => { // alternatives, up to ) or the end
    const options = [[]];
    while (i < source.length && source[i] !== ')') {
      const c = source[i++];
      let part;
      if (c === '|') { options.push([]); continue; }
      if (c === '^' || c === '$') continue;
      if (c === '[') part = set();
      else if (c === '(') {
        const skip = /^\?<?!/.test(source.slice(i, i + 3));
        if (source[i] === '?') i += source[i + 1] === '<' ? 3 : 2;
        part = any(); i++;
        if (skip) continue;
      } else if (c === '\\') { const e = source[i++]; if (e === 'b') continue; part = e === 's' ? () => ' ' : SETS[e] ? () => pick(SETS[e]) : () => e; }
      else part = () => c;
      const m = /^(?:\{(\d+)(,?)(\d*)\}|([*+?]))/.exec(source.slice(i));
      if (m) { i += m[0].length; const n = m[1] ? Number(m[1]) + (m[2] ? 2 : 0) : m[4] === '?' ? 1 : 12; const one = part; const most = Number(m[3] || Infinity); part = () => Array.from({ length: Math.min(n, most) }, one).join(''); }
      options.at(-1).push(part);
    }
    return () => pick(options).map((f) => f()).join('');
  };
  return any()();
}
