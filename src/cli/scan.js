import { runScan } from '../scanner/run.js';
import { visible } from '../shared/text.js';

const LABEL = { ok: 'OK', review: 'REVIEW', block: 'BLOCK' };

/** Exit code: 0 ok, 1 review, 2 block, 3 the scan failed. */
export async function scan({ names, flags }) {
  const { report, error } = await runScan(names.length ? { specs: names } : { project: process.cwd() }, 10 * 60_000);
  if (error) { console.error(`Could not scan: ${error}`); return 3; }
  if (flags.has('--json')) console.log(JSON.stringify(report, null, 2));
  else {
    const order = { block: 0, review: 1, ok: 2 };
    for (const p of report.packages.sort((a, b) => order[a.verdict] - order[b.verdict])) {
      const shown = p.findings.filter((f) => flags.has('--all') || f.level !== 'info');
      if (p.verdict === 'ok' && !p.direct && !(flags.has('--all') && shown.length)) continue;
      console.log(`${LABEL[p.verdict].padEnd(7)} ${p.ecosystem ? `${p.ecosystem}:` : ''}${p.name}@${p.version}${typeof p.jev === 'number' ? `  Jev: ${Math.round(p.jev * 100)}%` : ''}`);
      for (const f of shown) {
        console.log(`        ${f.level}: ${f.message}${f.file ? ` (${visible(f.file)}${f.line ? `:${f.line}` : ''})` : ''}`);
        if (f.excerpt) console.log(`          ${f.excerpt.slice(0, 160)}`);
      }
    }
    for (const p of report.problems) console.log(`NOTE    ${p}`);
    for (const note of report.notes) console.log(`NOTE    ${note}`);
    const n = (v) => report.packages.filter((p) => p.verdict === v).length;
    console.log(`\n${report.packages.length} packages scanned: ${n('block')} blocked, ${n('review')} to review, ${n('ok')} ok. ${report.jev ? 'Fixed rules and Jev.' : 'Fixed rules only; Jev is off.'}`);
  }
  return { ok: 0, review: 1, block: 2 }[report.verdict];
}
