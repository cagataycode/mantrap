// The scan thread. See run.js.
import { parentPort, workerData } from 'node:worker_threads';
import { scanProject, scanRequirements, scanSpecs } from './scan.js';

const { job } = workerData;
const scan = () => {
  if (job.project) return scanProject(job.project, job.opts);
  return job.requirements ? scanRequirements(job.requirements, job.opts) : scanSpecs(job.specs, job.opts);
};
try { parentPort.postMessage({ report: await scan() }); }
catch (e) { parentPort.postMessage({ error: e.message }); }
