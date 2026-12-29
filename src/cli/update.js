import { download } from '../scanner/openssf.js';

/** Download OpenSSF's malware list. After this, scans keep it up to date by themselves. */
export async function update() {
  console.log("Downloading OpenSSF's malware list (about 50 MB)...");
  try { console.log(`Done: ${(await download()).toLocaleString('en-US')} npm records.`); return 0; }
  catch (e) { console.error(`Could not download the list: ${e.message}`); return 3; }
}
