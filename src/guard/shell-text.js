// Turns the shell's shorthand for text into the text itself.

/** The words that {a,b} stands for. The reader marks an unquoted list with characters 1, 2 and 3. */
export function expandBraces(word) {
  let out = [word];
  for (let round = 0; round < 4 && out.length <= 64 && out.some((w) => w.includes('\u0001')); round++) {
    out = out.flatMap((w) => {
      const a = w.indexOf('\u0001'), b = w.indexOf('\u0003', a);
      if (a === -1) return [w];
      return w.slice(a + 1, b).split('\u0002').map((x) => w.slice(0, a) + x + w.slice(b + 1));
    });
  }
  return out.map((w) => w.replaceAll('\u0001', '{').replaceAll('\u0002', ',').replaceAll('\u0003', '}')).filter((w) => w !== '' || word === '');
}

const LETTERS = { n: '\n', t: '\t', r: '\r', a: '', b: '', e: '\u001b', E: '\u001b', f: '', v: '' };

/** Reads $'...' from after its opening quote. Returns the text and where it ends. */
export function unescapeAnsi(line, i) {
  let s = '';
  while (i < line.length && line[i] !== "'") {
    if (line[i] !== '\\') { s += line[i++]; continue; }
    const m = /^\\(?:x([\da-fA-F]{1,2})|u([\da-fA-F]{1,4})|([0-7]{1,3}))/.exec(line.slice(i, i + 8));
    if (m) { s += String.fromCharCode(m[3] ? parseInt(m[3], 8) : parseInt(m[1] ?? m[2], 16)); i += m[0].length; continue; }
    s += LETTERS[line[i + 1]] ?? line[i + 1] ?? ''; i += 2;
  }
  return [s, i + 1];
}

/** What echo or printf prints. */
export function echoed(words) {
  const [prog, ...args] = words;
  if (prog === 'printf') {
    const [format = '', ...rest] = args[0] === '--' ? args.slice(1) : args;
    let n = 0, text = '';
    do text += format.replace(/%[sb]/g, () => rest[n++] ?? ''); while (n && n < rest.length);
    return unescapeAnsi(text.replaceAll("'", "\\'"), 0)[0];
  }
  let escapes = false;
  while (/^-[neE]+$/.test(args[0] ?? '')) escapes = args.shift().includes('e') || escapes;
  const text = args.join(' ');
  return escapes ? unescapeAnsi(text.replaceAll("'", "\\'"), 0)[0] : text;
}
