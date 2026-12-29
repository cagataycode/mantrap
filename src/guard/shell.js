// A small shell reader: enough to see which programs a command line starts.

/** Split a command line into simple commands, each a list of words. Looks inside $(...), backticks and sh -c. */
export function commands(line, depth = 0) {
  if (depth > 5) return [];
  const out = [];
  let words = [], word = null, i = 0;
  const endWord = () => { if (word !== null) { words.push(word); word = null; } };
  const endCmd = (sep) => { endWord(); if (words.length) out.push({ words, sep }); words = []; };
  const sub = () => { // reads a $( ) body from i, returns it
    let n = 1, j = i;
    while (j < line.length && n) { if (line[j] === '(') n++; if (line[j] === ')') n--; j++; }
    const body = line.slice(i, j - 1); i = j; return body;
  };
  while (i < line.length) {
    const c = line[i];
    if (c === '\\') { if (line[i + 1] !== '\n') word = (word ?? '') + (line[i + 1] ?? ''); i += 2; continue; }
    if (c === "'") { const e = line.indexOf("'", i + 1); const end = e === -1 ? line.length : e; word = (word ?? '') + line.slice(i + 1, end); i = end + 1; continue; }
    if (c === '"') {
      word ??= ''; i++;
      while (i < line.length && line[i] !== '"') {
        if (line[i] === '\\') { word += line[i + 1] ?? ''; i += 2; }
        else if (line[i] === '$' && line[i + 1] === '(') { i += 2; out.push(...commands(sub(), depth + 1)); word += '$()'; }
        else word += line[i++];
      }
      i++; continue;
    }
    if (c === '$' && line[i + 1] === '(') { i += 2; out.push(...commands(sub(), depth + 1)); word = (word ?? '') + '$()'; continue; }
    if (c === '`') { const e = line.indexOf('`', i + 1); const end = e === -1 ? line.length : e; out.push(...commands(line.slice(i + 1, end), depth + 1)); word = (word ?? '') + '$()'; i = end + 1; continue; }
    if (c === '#' && word === null) { while (i < line.length && line[i] !== '\n') i++; continue; }
    if (/[ \t\r]/.test(c)) { endWord(); i++; continue; }
    if (c === '&' && (line[i + 1] === '>' || line[i - 1] === '>')) { word = (word ?? '') + c; i++; continue; }
    if (/[;\n&|(){}]/.test(c) && !((c === '{' || c === '}') && word !== null)) {
      const two = line.slice(i, i + 2);
      endCmd(two === '||' || two === '&&' ? two : c); i += two === '||' || two === '&&' ? 2 : 1; continue;
    }
    word = (word ?? '') + c; i++;
  }
  endCmd('');
  return out.flatMap((c) => unwrap(c, depth));
}

const WRAPPERS = new Set(['sudo', 'env', 'command', 'exec', 'time', 'nohup', 'nice', 'then', 'do', 'else', 'if', 'while', '!', 'builtin', 'timeout', 'xargs', 'corepack', 'stdbuf', 'doas']);

function unwrap(cmd, depth) {
  let w = [...cmd.words];
  for (;;) {
    while (w.length && /^\w+=/.test(w[0])) w.shift();
    if (!w.length) return [];
    const p = w[0].split('/').pop();
    if (p === 'env' && !w.slice(1).some((x) => !x.startsWith('-') && !/^\w+=/.test(x))) return [{ ...cmd, words: ['env'] }];
    if (WRAPPERS.has(p)) {
      w.shift();
      while (w.length && (w[0].startsWith('-') || (p === 'timeout' && /^\d/.test(w[0])))) w.shift();
      continue;
    }
    if (/^(?:ba|z|da|k)?sh$/.test(p)) {
      const at = w.findIndex((x, i) => i > 0 && /^-\w*c$/.test(x));
      if (at !== -1 && w[at + 1]) return [{ ...cmd, words: w }, ...commands(w[at + 1], depth + 1)];
    }
    if (p === 'eval') return [{ ...cmd, words: w }, ...commands(w.slice(1).join(' '), depth + 1)];
    return [{ ...cmd, words: [p, ...w.slice(1)] }];
  }
}
