// Runs scans off the main thread, so a package built to stall the scanner can be stopped at the deadline.
import { parentPort, workerData } from 'node:worker_threads';
import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { scanSpecs, scanPackages } from './scan.js';
import { fromLock, parseSpec, resolveTree } from './registry.js';

async function scanProject(dir, opts) {
  const lockText = await readFile(join(dir, 'package-lock.json'), 'utf8').catch(() => null);
  if (lockText) return scanPackages(fromLock(JSON.parse(lockText)), opts);
  const m = JSON.parse(await readFile(join(dir, 'package.json'), 'utf8'));
  const keep = {}, skipped = [];
  for (const k of ['dependencies', 'devDependencies', 'optionalDependencies']) {
    keep[k] = Object.fromEntries(Object.entries(m[k] ?? {}).filter(([n, r]) => {
      const kind = parseSpec(`${n}@${r}`).kind;
      if (kind === 'remote') skipped.push(n);
      return kind === 'registry';
    }));
  }
  const report = await scanPackages(await resolveTree(keep), opts);
  report.note = [report.note, 'No package-lock.json, so the versions scanned are the ones npm would pick today.'].filter(Boolean).join(' ');
  if (skipped.length) { report.problems.push(`not scanned, because they come from outside npm: ${skipped.join(', ')}`); if (report.verdict === 'ok') report.verdict = 'review'; }
  return report;
}

const { job } = workerData;
try { parentPort.postMessage({ report: job.project ? await scanProject(job.project, job.opts) : await scanSpecs(job.specs, job.opts) }); }
catch (e) { parentPort.postMessage({ error: e.message }); }
