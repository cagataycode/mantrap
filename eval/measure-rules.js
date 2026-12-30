// Measures the fixed rules on known malware and on popular packages.
//   node eval/measure-rules.js mal <file with one archive path per line, and optionally a tab and its samples/npm/... label> | good <file with one package name per line>
import { readFileSync, writeFileSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
const run = promisify(execFile);
import { inspectPackage } from '../src/scanner/package-rules.js';
import { easePreinstall, inspectHistory } from '../src/scanner/history-rules.js';
import { jevState, viewFor } from '../src/scanner/jev-view.js';
import { ruleVerdict } from '../src/scanner/verdict.js';
import { packument, fetchPackage } from '../src/scanner/registry.js';

const [kind, list, out] = process.argv.slice(2);
const items = readFileSync(list, 'utf8').split('\n').filter(Boolean);
const rows = [];
const label = (item) => item.split('samples/npm/')[1];

async function sample(zip) {
  const raw = JSON.parse((await run('python3', ['-I', new URL('read-sample.py', import.meta.url).pathname, zip], { maxBuffer: 1 << 30 })).stdout);
  const names = Object.keys(raw);
  const roots = names.filter((n) => /(?:^|\/)package\.json$/.test(n) && !n.includes('node_modules/')).sort((a, b) => a.split('/').length - b.split('/').length);
  const root = roots.length ? roots[0].slice(0, -'package.json'.length) : '';
  const files = new Map(names.filter((n) => n.startsWith(root)).map((n) => [n.slice(root.length), Buffer.from(raw[n], 'base64')]));
  return { files, links: [] };
}

async function one(item) {
  try {
    let pkg, content, doc, history = [];
    if (kind === 'mal') {
      const parts = label(item).split('/');
      pkg = { name: parts[1].replace(/^@([^@]+)@/, '@$1/'), version: parts[2] };
      content = await sample(item.split('\t')[0]);
      if (!content.files.has('package.json')) return rows.push({ item, skip: 'no package.json' });
    } else {
      doc = await packument(item);
      const version = doc['dist-tags'].latest;
      pkg = { name: item, version };
      const d = doc.versions[version].dist;
      content = await fetchPackage({ resolved: d.tarball, integrity: d.integrity });
      history = inspectHistory(pkg, doc);
    }
    const r = inspectPackage(pkg, content);
    const findings = [...r.findings, ...history], noHistory = ruleVerdict(r.findings);
    const state = jevState(pkg, viewFor(content, r), r.findings);
    if (doc) easePreinstall(findings, pkg, doc);
    rows.push({ item: kind === 'mal' ? label(item) : `${item}@${pkg.version}`, verdict: ruleVerdict(findings), noHistory, findings, state });
  } catch (e) { rows.push({ item, skip: e.message.slice(0, 200) }); }
}
const queue = [...items];
await Promise.all(Array.from({ length: kind === 'mal' ? 4 : 10 }, async () => { while (queue.length) await one(queue.shift()); }));
const done = rows.filter((r) => !r.skip);
const n = (v) => done.filter((r) => r.verdict === v).length;
console.log(`${kind}: ${done.length} scanned, ${rows.length - done.length} skipped | block ${n('block')} review ${n('review')} ok ${n('ok')}`);
if (out) writeFileSync(out, JSON.stringify(rows, null, 1));
