// Reads an npm tarball in memory. Nothing is written to disk, so nothing in it can run.
import { gunzipSync } from 'node:zlib';

const MAX_UNPACKED = 300 * 1024 * 1024;

const str = (b, s, n) => {
  const part = b.subarray(s, s + n);
  const z = part.indexOf(0);
  return part.subarray(0, z === -1 ? n : z).toString('utf8');
};

function size(b) {
  if (b[124] & 0x80) { // base-256, used for very large files
    let v = 0;
    for (let i = 125; i < 136; i++) v = v * 256 + b[i];
    return v;
  }
  return parseInt(str(b, 124, 12).trim() || '0', 8);
}

function paxPath(data) {
  let off = 0, path = null;
  while (off < data.length) {
    const sp = data.indexOf(32, off);
    const len = sp === -1 ? NaN : parseInt(data.subarray(off, sp).toString(), 10);
    if (!(len > 0)) break;
    const rec = data.subarray(sp + 1, off + len - 1).toString('utf8');
    if (rec.startsWith('path=')) path = rec.slice(5);
    off += len;
  }
  return path;
}

export function readTarball(gz, max = MAX_UNPACKED) {
  const buf = gunzipSync(gz, { maxOutputLength: max });
  const files = new Map();
  const links = [];
  let off = 0, nextName = null;
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every((x) => x === 0)) break;
    const n = size(h);
    if (!Number.isFinite(n) || n < 0 || off + 512 + n > buf.length) throw new Error('malformed tarball');
    const type = String.fromCharCode(h[156] || 48);
    const data = buf.subarray(off + 512, off + 512 + n);
    off += 512 + Math.ceil(n / 512) * 512;
    if (type === 'x') { nextName = paxPath(data) ?? nextName; continue; }
    if (type === 'L') { nextName = str(data, 0, data.length); continue; }
    if (type === 'g' || type === 'K') continue;
    const prefix = str(h, 257, 5) === 'ustar' ? str(h, 345, 155) : '';
    const full = nextName ?? (prefix ? `${prefix}/${str(h, 0, 100)}` : str(h, 0, 100));
    nextName = null;
    const rel = full.replace(/^\.\//, '').split('/').slice(1).join('/'); // npm strips the first folder
    if (type === '0' || type === '7') { if (rel) files.set(rel, data); }
    else if (type === '1' || type === '2') links.push(rel);
  }
  return { files, links };
}

/** Read a large tar stream file by file. Only files that `want` accepts are kept in memory. */
export async function eachFile(stream, want, found) {
  let buf = Buffer.alloc(0), nextName = null, entry = null;
  for await (const chunk of stream) {
    buf = buf.length ? Buffer.concat([buf, chunk]) : chunk;
    for (;;) {
      if (!entry) {
        if (buf.length < 512) break;
        const h = buf.subarray(0, 512);
        if (h.every((x) => x === 0)) { buf = buf.subarray(512); continue; }
        const type = String.fromCharCode(h[156] || 48), n = size(h);
        if (!Number.isFinite(n) || n < 0 || n > MAX_UNPACKED) throw new Error('malformed tarball');
        const prefix = str(h, 257, 5) === 'ustar' ? str(h, 345, 155) : '';
        const path = nextName ?? (prefix ? `${prefix}/` : '') + str(h, 0, 100);
        if (type !== 'x') nextName = null;
        entry = { type, n, path, left: Math.ceil(n / 512) * 512, keep: type === 'x' || (type === '0' && want(path)) };
        buf = buf.subarray(512);
      }
      if (entry.keep) {
        if (buf.length < entry.left) break;
        const data = buf.subarray(0, entry.n);
        if (entry.type === 'x') nextName = paxPath(data) ?? nextName;
        else found(data);
      }
      const used = Math.min(buf.length, entry.left);
      buf = buf.subarray(used);
      entry.left -= used;
      if (entry.left) break;
      entry = null;
    }
  }
  if (entry || buf.length) throw new Error('the download was cut short');
}
