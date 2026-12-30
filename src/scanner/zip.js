// Reads a zip file, such as a Python wheel, in memory. Nothing is written to disk, so nothing in it can run.
import { inflateRawSync } from 'node:zlib';

const MAX_UNPACKED = 300 * 1024 * 1024;
const END = 0x06054b50, ENTRY = 0x02014b50, LOCAL = 0x04034b50;
const LINK = 0o120000;

/** Returns {files, links} like readTarball. Throws when the zip can't be read in full. */
export function readZip(buf, max = MAX_UNPACKED) {
  let end = buf.length - 22;
  while (end >= 0 && buf.readUInt32LE(end) !== END) end--;
  if (end < 0) throw new Error('malformed zip');
  const count = buf.readUInt16LE(end + 10);
  let at = buf.readUInt32LE(end + 16), total = 0;
  if (count === 0xffff || at === 0xffffffff) throw new Error('zip files this large are not read');
  const files = new Map(), links = [];
  for (let n = 0; n < count; n++) {
    if (at + 46 > buf.length || buf.readUInt32LE(at) !== ENTRY) throw new Error('malformed zip');
    const flags = buf.readUInt16LE(at + 8), method = buf.readUInt16LE(at + 10), packed = buf.readUInt32LE(at + 20), size = buf.readUInt32LE(at + 24);
    const nameSize = buf.readUInt16LE(at + 28), mode = buf.readUInt32LE(at + 38) >>> 16, start = buf.readUInt32LE(at + 42);
    const name = buf.toString('utf8', at + 46, at + 46 + nameSize);
    at += 46 + nameSize + buf.readUInt16LE(at + 30) + buf.readUInt16LE(at + 32);
    if (name.endsWith('/')) continue;
    if ((mode & 0o170000) === LINK) { links.push(name); continue; }
    if (flags & 1) throw new Error('the zip is locked with a password');
    if ((total += size) > max) throw new Error('package is too large to scan');
    if (start + 30 > buf.length || buf.readUInt32LE(start) !== LOCAL) throw new Error('malformed zip');
    const from = start + 30 + buf.readUInt16LE(start + 26) + buf.readUInt16LE(start + 28);
    const data = buf.subarray(from, from + packed);
    if (method !== 0 && method !== 8) throw new Error('the zip is packed in a way that is not supported');
    files.set(name, method === 0 ? data : inflateRawSync(data, { maxOutputLength: Math.max(size, 1) }));
  }
  return { files, links };
}
