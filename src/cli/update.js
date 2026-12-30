import { download } from '../scanner/openssf.js';

/** Download OpenSSF's malware lists. After this, scans keep it up to date by themselves. */
export async function update() {
  console.log("Downloading OpenSSF's malware list (about 50 MB)...");
  try { const n = await download(); console.log(`Done: ${n.npm.toLocaleString('en-US')} records for npm and ${n.pypi.toLocaleString('en-US')} for Python.`); return 0; }
  catch (e) { console.error(`Could not download the list: ${e.message}`); return 3; }
}
