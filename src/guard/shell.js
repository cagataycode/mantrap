// A small shell reader: enough to see which programs a command line starts, however they are quoted or wrapped.
import { expandBraces, unescapeAnsi } from './shell-text.js';
import { unwrap } from './unwrap.js';

const MAX_DEPTH = 8;
const MAX_READ = 600_000; // characters in total, counting nested commands again
const MAX_EXPANDED = 100_000; // characters added by variables, so that X=$X$X can't grow without end

let last = {}; // the same line is read several times in one check

/**
 * Split a command line into simple commands, in the order they start. Looks inside $(...), sh -c, xargs, find -exec and so on.
 * Each has: words, the program's full path, redirects, env (settings before it), subs (commands whose output it uses),
 * pipe (its pipeline, first stage first), at (its place there), cd (folder changes before it) and input (known text on its standard input).
 */
export function commands(line) {
  if (line !== last.line) last = { line, found: read(String(line), { vars: new Map(), files: new Map(), cd: '', left: MAX_EXPANDED, toRead: MAX_READ }, 0) };
  return last.found;
}

function read(line, ctx, depth) {
  ctx.toRead -= line.length;
  if (depth > MAX_DEPTH || ctx.toRead < 0) return ctx.toRead < 0 || line.trim() ? [{ words: ['too-deep'], path: 'too-deep', sep: '', redirects: [], env: [], subs: [], pipe: [], at: 0, cd: ctx.cd }] : [];
  const again = (text) => read(text, ctx, depth + 1);
  const stages = [];
  let i = 0, word = null, target = null, heredocs = [], notFound = 0, nested = 0;
  const fresh = () => ({ words: [], redirects: [], subs: [], inner: [], sep: '' });
  let cmd = fresh();

  const endWord = () => {
    if (word === null) return;
    const all = expandBraces(word);
    word = null;
    if (target) { target.to = all[0]; target = null; } else cmd.words.push(...all);
  };
  const endCmd = (sep) => {
    endWord(); target = null;
    if (cmd.words.length || cmd.redirects.length || cmd.inner.length) { cmd.sep = sep; remember(cmd.words, ctx); stages.push(cmd); }
    cmd = fresh();
  };
  const sub = (body) => {
    const list = again(body);
    for (const r of list) { cmd.inner.push(r); cmd.subs.push(r); }
    return printed(list) ?? '$()';
  };
  const add = (text, split) => { // an unquoted variable can hold several words
    if (!split || !/\s/.test(text)) { word = (word ?? '') + text; return; }
    const parts = text.split(/\s+/);
    parts.forEach((p, n) => { if (n) endWord(); if (p) word = (word ?? '') + p; });
  };

  /** Reads what a $ starts, from i. Returns its text, or as much as is known of it. */
  function dollar(text, at) {
    const next = text[at + 1];
    if (next === '(') {
      if (text[at + 2] === '(') { const e = closing(text, at + 3); if (text[e + 1] === ')') { quoted(text.slice(at + 3, e)); return ['0', e + 2]; } }
      const e = closing(text, at + 2);
      return [sub(text.slice(at + 2, e)), e + 1];
    }
    if (next === '{') {
      const e = closing(text, at + 2, '{', '}'), body = text.slice(at + 2, e);
      const m = /^(\w+)(?::?[-=]([\s\S]*)|:(\d+)(?::(\d+))?)?$/.exec(body);
      if (!m) { if (/[$`]/.test(body)) quoted(body); return [`\${${body}}`, e + 1]; }
      let v = known(m[1]);
      if (v !== undefined && m[3]) v = v.slice(+m[3], m[4] ? +m[3] + +m[4] : undefined);
      const other = m[2] === undefined ? undefined : quoted(m[2]);
      return [v ?? (/^(?:HOME|PWD)$/.test(m[1]) ? undefined : other) ?? `$${m[1]}`, e + 1];
    }
    const m = /^(?:[A-Za-z_]\w*|[@*])/.exec(text.slice(at + 1, at + 80));
    if (!m) return ['$', at + 1];
    return [/[@*]/.test(m[0]) ? '' : known(m[0]) ?? `$${m[0]}`, at + 1 + m[0].length];
  }
  function known(name) {
    const v = name === 'IFS' ? ' ' : ctx.vars.get(name);
    if (v === undefined || v.length > ctx.left) return undefined;
    ctx.left -= v.length;
    return v;
  }
  /** Text as the shell sees it inside double quotes. */
  function quoted(text) {
    if (nested > 20) return text;
    nested++;
    let s = '';
    for (let k = 0; k < text.length;) {
      const c = text[k];
      if (c === '\\') { const n = text[k + 1] ?? ''; s += n === '\n' ? '' : /[$`"\\]/.test(n) ? n : c + n; k += 2; }
      else if (c === '$') { const [t, to] = dollar(text, k); s += t; k = to; }
      else if (c === '`') { const e = until(text, '`', k + 1); s += sub(text.slice(k + 1, e)); k = e + 1; }
      else s += text[k++];
    }
    nested--;
    return s;
  }
  /** Reads here-documents that start on the next line. */
  function bodies() {
    for (const h of heredocs) {
      let at = i, end = -1;
      while (at < line.length && notFound < 50) {
        const e = until(line, '\n', at), text = line.slice(at, e);
        if ((h.tabs ? text.replace(/^\t+/, '') : text).replace(/\r$/, '') === h.end) { end = at; at = e + 1; break; }
        at = e + 1;
      }
      if (end === -1) { notFound++; continue; } // no end marker: read the rest as commands
      const body = line.slice(i, end);
      h.redirect.text = h.literal ? body : quotedFor(h.cmd, body);
      i = at;
    }
    heredocs = [];
  }
  const quotedFor = (owner, body) => { const now = cmd; cmd = owner; const s = quoted(body); cmd = now; return s; };

  while (i < line.length) {
    const c = line[i];
    if (c === '\\') { if (line[i + 1] !== '\n') word = (word ?? '') + (line[i + 1] ?? ''); i += 2; continue; }
    if (c === "'") { const e = until(line, "'", i + 1); word = (word ?? '') + line.slice(i + 1, e); i = e + 1; continue; }
    if (c === '"') { const e = closing(line, i + 1, null, '"'); word = (word ?? '') + quoted(line.slice(i + 1, e)); i = e + 1; continue; }
    if (c === '$') {
      if (line[i + 1] === "'") { const [t, to] = unescapeAnsi(line, i + 2); word = (word ?? '') + t; i = to; continue; }
      if (line[i + 1] === '"') { i++; continue; }
      const [t, to] = dollar(line, i); add(t, true); i = to; continue;
    }
    if (c === '`') { const e = until(line, '`', i + 1); add(sub(line.slice(i + 1, e)), true); i = e + 1; continue; }
    if (c === '#' && word === null) { i = until(line, '\n', i); continue; }
    if (/[ \t\r]/.test(c)) { endWord(); i++; continue; }
    if (c === '<' || c === '>' || (c === '&' && line[i + 1] === '>')) {
      if (c !== '&' && line[i + 1] === '(') { const e = closing(line, i + 2); sub(line.slice(i + 2, e)); word = (word ?? '') + `${c}()`; i = e + 1; continue; }
      if (/^\d+$/.test(word ?? '')) word = null; else endWord();
      const op = /^(?:&>>?|<<<|<<-?|<>|<&|>>|>&|>\||[<>])/.exec(line.slice(i, i + 3))[0];
      i += op.length;
      if (/^<<-?$/.test(op)) {
        const m = /^[ \t]*(?:'([^'\n]+)'|"([^"\n]+)"|(\\?)([\w.!-]+))/.exec(line.slice(i, i + 200));
        if (m) {
          const redirect = { op: '<<', to: '', text: '' };
          cmd.redirects.push(redirect);
          heredocs.push({ end: m[1] ?? m[2] ?? m[4], literal: !m[4] || m[3] !== '', tabs: op === '<<-', redirect, cmd });
          i += m[0].length;
        }
        continue;
      }
      target = { op, to: '' };
      cmd.redirects.push(target);
      continue;
    }
    if (c === '{' || c === '}') {
      const list = c === '{' && /^\{([^\s{}'"`$;|&()]*,[^\s{}'"`$;|&()]*)\}/.exec(line.slice(i, i + 500));
      if (list) { word = (word ?? '') + `\u0001${list[1].replaceAll(',', '\u0002')}\u0003`; i += list[0].length; continue; }
      const group = word === null && (!cmd.words.length || cmd.words[0] === 'function') && (c === '}' || /\s/.test(line[i + 1] ?? ' '));
      if (group) { endCmd(c); i++; continue; }
      word = (word ?? '') + c; i++; continue;
    }
    if (/[;\n&|()]/.test(c)) {
      const two = line.slice(i, i + 2);
      const op = two === '||' || two === '&&' || two === '|&' ? two : c;
      endCmd(op === '|&' ? '|' : op); i += op.length;
      if (c === '\n' && heredocs.length) bodies();
      continue;
    }
    word = (word ?? '') + c; i++;
  }
  endCmd('');

  const out = [];
  let pipe = [];
  for (const s of stages) {
    Object.assign(s, { pipe, at: pipe.length });
    pipe.push(s);
    for (const r of s.inner) out.push(r); // no spread: a huge line has too many
    s.run = unwrap(s, ctx, again);
    for (const r of s.run) out.push(r);
    if (s.sep !== '|') pipe = [];
  }
  return out;
}

/** Keeps X=value and `for X in a b`, so that $X can be read later. */
function remember(words, ctx) {
  if (words[0] === 'for' && words[2] === 'in') { ctx.vars.set(words[1], words.slice(3).join(' ')); return; }
  const list = /^(?:export|local|readonly|declare|typeset)$/.test(words[0] ?? '') ? words.slice(1) : words;
  if (!list.every((w) => /^(?:\w+=|-)/.test(w))) return;
  for (const w of list) {
    const at = w.indexOf('=');
    if (at < 1) continue;
    if (/\$\(\)/.test(w)) ctx.vars.delete(w.slice(0, at)); else ctx.vars.set(w.slice(0, at), w.slice(at + 1));
  }
}

/** What $(...) gives when it only prints fixed text, such as $(echo rm). */
function printed(inner) {
  const last = inner.at(-1);
  return last && !last.redirects.length && last.text !== undefined ? last.text.replace(/\n+$/, '') : undefined;
}

const until = (text, mark, from) => { const e = text.indexOf(mark, from); return e === -1 ? text.length : e; };

/** Where the bracket or quote opened before `from` closes. Skips quotes and escapes. */
function closing(text, from, open = '(', close = ')', depth = 0) {
  if (depth > 40) return text.length;
  let n = 1, k = from;
  for (; k < text.length; k++) {
    const c = text[k];
    if (c === '\\') k++;
    else if (c === close && --n === 0) return k;
    else if (c === open) n++;
    else if (close === '"') { if (c === '$' && text[k + 1] === '(') k = closing(text, k + 2, '(', ')', depth + 1); else if (c === '`') k = until(text, '`', k + 1); }
    else if (c === "'" ) k = until(text, "'", k + 1);
    else if (c === '"') k = closing(text, k + 1, null, '"', depth + 1);
  }
  return text.length;
}
