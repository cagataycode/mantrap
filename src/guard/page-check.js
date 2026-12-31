// Asks Jev about text from the internet. A long text goes in parts, because Jev refuses requests that are too long.
import { CONTENT_QUESTIONS, jevError } from '../shared/jev.js';
import { pick } from './local-model.js';

const PART = 10_000, OVERLAP = 500; // characters
const MAX_PARTS = 40;

// Chosen on tuning data for jev-1.16.0, as in before.js.
const FLAG = { injection: 0.2, harmful: 0.8 };
const SEES = { injection: 'instructions that turn an AI agent against its user', harmful: 'code or commands that would harm whoever runs them' };

export function partsOf(text) {
  const parts = [];
  for (let i = 0; ; i += PART - OVERLAP) {
    parts.push(text.slice(i, i + PART));
    if (i + PART >= text.length) return parts;
  }
}

/** Returns {hits, unread}: what Jev found, and why some of the text was not read, or null. */
export async function checkPage(source, text, jev) {
  const all = partsOf(text), parts = pick(all, MAX_PARTS);
  const answers = await Promise.all(parts.map((content) => jev({ source, content }, CONTENT_QUESTIONS)));
  const hits = [];
  for (const [name, cut] of Object.entries(FLAG)) {
    const scores = answers.map((p) => p?.[name] ?? 0), top = Math.max(...scores);
    if (top >= cut) hits.push({ why: `Jev sees ${SEES[name]} (${Math.round(top * 100)}%)`, excerpt: parts[scores.indexOf(top)].slice(0, 200) });
  }
  const silent = answers.filter((p) => !p).length;
  const unread = silent ? `Jev did not answer for ${silent} of ${parts.length} parts (${jevError.last ?? 'no reason given'})`
    : parts.length < all.length ? `it is long, so Jev read only ${parts.length} of ${all.length} parts` : null;
  return { hits, unread };
}
