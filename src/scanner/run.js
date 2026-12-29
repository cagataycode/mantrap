// Runs a scan on its own thread, so a package built to stall the scanner can be stopped at the deadline.
import { Worker } from 'node:worker_threads';

export function runScan(job, ms = 95_000) {
  return new Promise((done) => {
    const w = new Worker(new URL('./worker.js', import.meta.url), { workerData: { job } });
    const finish = (r) => { clearTimeout(t); w.terminate(); done(r); };
    const t = setTimeout(() => finish({ error: 'the scan ran out of time' }), ms);
    w.once('message', finish);
    w.once('error', (e) => finish({ error: e.message }));
  });
}
