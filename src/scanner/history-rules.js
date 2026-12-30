import { visible } from '../shared/text.js';

/** Rules that need the package's publishing history. */
export function inspectHistory({ version }, doc, now = Date.now()) {
  const out = [];
  const add = (level, id, message) => out.push({ level, id, message });
  const t = Date.parse(doc.time?.[version]);
  if (!t) return out;
  const hours = (now - t) / 3.6e6;
  if (hours < 72) add('medium', 'new-version', `this version is only ${hours < 1 ? 'minutes' : `${Math.round(hours)} hours`} old`);
  const born = Date.parse(doc.time.created);
  if (now - born < 30 * 864e5) add('medium', 'new-package', `the package was first published ${Math.max(1, Math.round((now - born) / 864e5))} days ago`);
  const earlier = Object.keys(doc.versions).filter((v) => !v.includes('-') && Date.parse(doc.time[v]) < t)
    .sort((a, b) => Date.parse(doc.time[a]) - Date.parse(doc.time[b]));
  const cur = doc.versions[version], prev = doc.versions[earlier.at(-1)];
  if (!cur || !prev) return out;
  const hook = (v) => ['preinstall', 'install', 'postinstall'].some((k) => v.scripts?.[k]);
  if (hook(cur) && !hook(prev)) add('high', 'new-install-script', 'this version adds an install script that the version before it did not have');
  const signed = (v) => Boolean(v.dist?.attestations || v._npmUser?.trustedPublisher);
  if (signed(prev) && !signed(cur)) add('high', 'lost-provenance', 'earlier versions were published with proof of their source, and this one was not');
  const known = new Set(earlier.map((v) => doc.versions[v]?._npmUser?.name));
  if (cur._npmUser?.name && !known.has(cur._npmUser.name) && hours < 24 * 30) add('medium', 'new-publisher', `first release by the account "${visible(cur._npmUser.name)}"`);
  return out;
}

/** A preinstall script that has been there, word for word, for three months is how that package works, not a new attack. */
export function easePreinstall(findings, { version }, doc, now = Date.now()) {
  const found = findings.find((f) => f.id === 'preinstall-script');
  const script = doc.versions[version]?.scripts?.preinstall;
  if (!found || !script) return;
  if (Object.entries(doc.versions).some(([v, d]) => v !== version && d.scripts?.preinstall === script && now - Date.parse(doc.time?.[v]) > 90 * 864e5)) found.level = 'info';
}
