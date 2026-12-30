// Measures the guard's search for passwords and keys.
//   node eval/measure-secrets.js examples <examples.jsonl>     labeled texts (see read-guard-sets.py for the format)
//   node eval/measure-secrets.js packages <names.txt>          real files from npm packages: how many are flagged, by file type
//   node eval/measure-secrets.js repos <names.txt>             the same for GitHub repositories, one owner/name per line, for tests and lock files
import { readFileSync } from 'node:fs';
import { fetchPackage, packument } from '../src/scanner/registry.js';
import { readTarball } from '../src/scanner/tar.js';
import { secretsIn } from '../src/guard/secrets.js';

const [mode, list] = process.argv.slice(2);
const lines = readFileSync(list, 'utf8').split('\n').filter(Boolean);
const totals = new Map();
const count = (group, text) => {
  const t = totals.get(group) ?? { texts: 0, flagged: 0 };
  t.texts++; if (secretsIn(text).length) t.flagged++;
  totals.set(group, t);
};

function type(path, text) {
  if (/(?:package-lock|npm-shrinkwrap)\.json$|(?:yarn|bun|deno|Cargo|composer|poetry)\.lock$|pnpm-lock\.yaml$/.test(path)) return 'lock file';
  if (/\.map$/.test(path)) return 'source map';
  if (/\.min\.(?:[cm]?js|css)$/.test(path) || (/\.[cm]?js$/.test(path) && text.length > 20_000 && text.length / text.split('\n').length > 500)) return 'minified bundle';
  if (/(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|__fixtures__|mocks?|__mocks__|e2e|testdata)\/|\.(?:test|spec)\./i.test(path)) return 'tests and fixtures';
  if (/\.(?:[cm]?[jt]sx?|vue|svelte|py|rb|go|c|h|cc|java|sh)$/.test(path)) return 'source';
  if (/\.(?:mdx?|txt|html?|rst)$/i.test(path)) return 'docs';
  if (/\.(?:json|ya?ml|toml|ini|xml|plist|sql|cfg|conf|lock)$|(?:^|\/)\.\w+(?:rc|ignore)$|\.env[^/]*$/.test(path)) return 'config and data';
  return null;
}

async function archive(name) {
  if (mode === 'repos') {
    const res = await fetch(`https://codeload.github.com/${name}/tar.gz/HEAD`, { signal: AbortSignal.timeout(60_000) });
    if (!res.ok || Number(res.headers.get('content-length')) > 25e6) throw new Error('not read');
    return readTarball(Buffer.from(await res.arrayBuffer()));
  }
  const doc = await packument(name);
  const { tarball, integrity } = doc.versions[doc['dist-tags'].latest].dist;
  return fetchPackage({ resolved: tarball, integrity });
}

if (mode === 'examples') {
  for (const l of lines) { const r = JSON.parse(l); count(`${r.bad ? 'secret' : 'safe'}  ${r.group}`, r.text); }
} else {
  let skipped = 0;
  await Promise.all(Array.from({ length: 4 }, async () => {
    while (lines.length) {
      try {
        for (const [path, data] of (await archive(lines.shift())).files) {
          if (data.length < 20 || data.length > 2_000_000) continue;
          const text = data.toString('utf8'), group = type(path, text);
          if (group) count(group, text);
        }
      } catch { skipped++; }
    }
  }));
  if (skipped) console.log(`${skipped} archives could not be read`);
}
for (const [group, t] of [...totals].sort()) console.log(group.padEnd(52), String(t.texts).padStart(7), ' flagged', String(t.flagged).padStart(5), ` ${(100 * t.flagged / t.texts).toFixed(2)}%`);
