// The scan thread. See run.js.
import { parentPort, workerData } from 'node:worker_threads';
import { scanProject, scanSpecs } from './scan.js';

const { job } = workerData;
try { parentPort.postMessage({ report: job.project ? await scanProject(job.project, job.opts) : await scanSpecs(job.specs, job.opts) }); }
catch (e) { parentPort.postMessage({ error: e.message }); }
