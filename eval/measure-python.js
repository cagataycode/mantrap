// Measures the Python rules on known malware and on popular packages.
//   node eval/measure-python.js mal <file with one archive path per line> [out.json]
//   node eval/measure-python.js good <file with one PyPI name per line> [out.json]
import { readFileSync, writeFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fetchPython, project, pythonHistory } from '../src/scanner/pypi.js';
import { inspectPython } from '../src/scanner/python-rules.js';
import { jevState, viewFor } from '../src/scanner/jev-view.js';
import { ruleVerdict } from '../src/scanner/verdict.js';

const run = promisify(execFile);
const [kind, list, out] = process.argv.slice(2);
const queue = readFileSync(list, 'utf8').split('\n').filter(Boolean), rows = [];

/** A sample, with its files named from the folder that holds setup.py or the package itself. */
async function sample(path) {
  const { stdout } = await run('python3', ['-I', new URL('read-sample.py', import.meta.url).pathname, path], { maxBuffer: 1 << 30 });
  const raw = Object.entries(JSON.parse(stdout));
  const depth = (f) => f.split('/').length;
  const root = raw.map(([f]) => f).filter((f) => /(?:^|\/)(?:setup\.py|PKG-INFO|pyproject\.toml)$/.test(f)).sort((a, b) => depth(a) - depth(b))[0]?.replace(/[^/]+$/, '') ?? '';
  return { files: new Map(raw.map(([f, data]) => [f.startsWith(root) ? f.slice(root.length) : f, Buffer.from(data, 'base64')])), links: [] };
}

async function one(line) {
  const [path, label = path] = line.split('\t');
  try {
    const name = kind === 'mal' ? label.replace('samples/pypi/', '').replace(/^(?:malicious_intent|compromised_lib)\//, '').split('/')[0] : path;
    const doc = kind === 'good' && await project(name);
    const pkg = { name, version: doc ? doc.info.version : '0' };
    const content = kind === 'mal' ? await sample(path) : await fetchPython(pkg);
    const r = inspectPython(pkg, content);
    const findings = [...r.findings, ...(doc ? pythonHistory(pkg, doc) : [])];
    rows.push({ item: label, verdict: ruleVerdict(findings), findings, state: jevState(pkg, viewFor(content, r), r.findings) });
  } catch (e) { rows.push({ item: label, skip: e.message.slice(0, 200) }); }
}
await Promise.all(Array.from({ length: kind === 'mal' ? 4 : 10 }, async () => { while (queue.length) await one(queue.shift()); }));
const done = rows.filter((r) => !r.skip), n = (v) => done.filter((r) => r.verdict === v).length;
console.log(`${kind}: ${done.length} scanned, ${rows.length - done.length} skipped | block ${n('block')} review ${n('review')} ok ${n('ok')}`);
if (out) writeFileSync(out, JSON.stringify(rows, null, 1));
