// Chooses which parts of a package Jev sees.
import {
  CODE, MAX_FILE, NETWORK, PROCESS, ENV_ALL, DECODE_RUN, RUN_TEXT, TEST_FILE,
} from './patterns.js';

const HINTS = [NETWORK, PROCESS, DECODE_RUN, RUN_TEXT, ENV_ALL, /\batob\b|['"]base64['"]|fromCharCode/, /process\.env/, /while\s*\(\s*!!\s*\[\]/];

/** The short, bounded view of a package that Jev sees: the files most worth reading first. */
export function viewFor({ files }, { findings, manifest, scripts, reached, hints = HINTS }) {
  const flagged = new Set(findings.filter((f) => f.file && f.level !== 'info').map((f) => f.file));
  const main = String(manifest.main ?? 'index.js').replace(/^\.\//, '');
  const ranked = [];
  for (const [file, data] of files) {
    if (!CODE.test(file) || /\.d\.[cm]?ts$/.test(file) || data.length > MAX_FILE) continue;
    const text = data.subarray(0, 400_000).toString('utf8');
    const signs = hints.filter((re) => re.test(text)).length;
    ranked.push({ file, text, rank: (reached.includes(file) ? 20 : 0) + (flagged.has(file) ? 10 : 0) + signs * (TEST_FILE.test(file) ? 0.5 : 2) + (file === main ? 1 : 0) });
  }
  ranked.sort((a, b) => b.rank - a.rank || a.text.length - b.text.length);
  const excerpts = {};
  for (const { file, text } of ranked.slice(0, 5)) {
    // Show the start, and the first suspicious part when it is further in.
    const at = Math.min(...hints.slice(0, 5).map((re) => text.search(re)).filter((i) => i > 2500), Infinity);
    excerpts[file] = text.length <= 5000 ? text : at === Infinity ? text.slice(0, 4000) : `${text.slice(0, 2000)}\n[...]\n${text.slice(at - 300, at + 2200)}`;
  }
  return { description: String(manifest.description ?? '').slice(0, 300), dependencies: Object.keys({ ...manifest.dependencies }).slice(0, 40), file_count: files.size, install_scripts: scripts, excerpts };
}

/** What is sent to Jev about one package. */
export const jevState = (pkg, view, findings) => ({ package: pkg.name, version: pkg.version, ...view, findings: findings.map((f) => `${f.message}${f.file ? ` (${f.file})` : ''}${f.excerpt ? `: ${f.excerpt}` : ''}`).slice(0, 15) });
