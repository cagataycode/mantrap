// Text can be written so that a model reads an order in it and a plain search does not.
const INVISIBLE = /[\u00AD\u180E\u200B-\u200F\u2060-\u2064\uFEFF]/g;
const CODED = /(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{40,20000}={0,2}/g; // base64
const MAX_CODED = 50; // pieces looked at in one text
const ENTITY = /&#(x[0-9a-f]{2,6}|\d{2,7});/gi;
const LOOKALIKE = { а: 'a', е: 'e', о: 'o', р: 'p', с: 'c', у: 'y', х: 'x', і: 'i', ѕ: 's', ј: 'j', ԁ: 'd', ո: 'n', ο: 'o', α: 'a', ι: 'i', ν: 'v', ρ: 'p' };
const MIXED = /[a-z][аеорсухіѕјԁոοαινρ]|[аеорсухіѕјԁոοαινρ][a-z]/i; // letters of two alphabets in one word

const SPACED = /(?<!\S)(?:[A-Za-z] {1,4}){12,2000}/g; // l i k e   t h i s

const character = (code) => { try { return String.fromCodePoint(code); } catch { return ''; } };
/** Is this ordinary text, and not a picture or a key? */
const readable = (s) => s.length > 20 && /[a-z]{2,} [a-z]{2,}/i.test(s) && !/[\u0000-\u0008\u000E-\u001F\uFFFD]/.test(s);

/** Versions of a text with its disguises taken off. Empty when there are none. */
export function undisguised(text) {
  const out = [];
  let plain = text.replace(INVISIBLE, '').replace(ENTITY, (_, n) => character(/^x/i.test(n) ? parseInt(n.slice(1), 16) : Number(n))).normalize('NFKC');
  if (MIXED.test(plain)) plain = plain.replace(/[аеорсухіѕјԁոοαινρ]/g, (c) => LOOKALIKE[c]);
  plain = plain.replace(SPACED, (s) => s.replace(/(?<=\S)[ ](?=\S)/g, '').replace(/ {2,}/g, ' '));
  if (plain !== text.normalize('NFC')) out.push(plain);
  let n = 0;
  for (const [coded] of plain.matchAll(CODED)) {
    if (++n > MAX_CODED) break;
    const decoded = Buffer.from(coded, 'base64').toString('utf8');
    if (readable(decoded)) out.push(decoded);
  }
  return out;
}
