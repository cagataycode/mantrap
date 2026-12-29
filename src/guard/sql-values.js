// Reads the rows of SQL INSERT statements, so that a value can be matched to its column.

const INSERT = /\bINSERT\s{1,20}(?:IGNORE\s{1,20})?INTO\s{1,20}[\w."`\[\]]{1,120}\s{0,20}\((?<columns>[^()]{1,2000})\)\s{0,80}VALUES/gi;
const PART = /'(?:[^']|'')*'|[(),;]|[^'(),;]+/y;
// Settings tables keep the name in one column and the value in the next.
const LABEL = /^(?:key|name|setting|option|param(?:eter)?|config)(?:_?(?:key|name))?$/i;

/** String values in INSERT rows: [{column, start, end}], without the quotes. */
export function sqlValues(text) {
  const out = [];
  INSERT.lastIndex = 0;
  for (let m; (m = INSERT.exec(text));) {
    const columns = m.groups.columns.split(',').map((c) => c.trim().replace(/^["`\[]|["`\]]$/g, ''));
    let depth = 0, column = 0, label = null, at = INSERT.lastIndex;
    for (;;) {
      PART.lastIndex = at;
      const part = PART.exec(text)?.[0];
      if (!part || part === ';') break;
      if (part === '(') { if (++depth === 1) { column = 0; label = null; } }
      else if (part === ')') { if (--depth < 0) break; }
      else if (part === ',') { if (depth === 1) column++; }
      else if (part[0] === "'" && depth > 0) {
        const name = columns[column] ?? '';
        const [start, end] = [at + 1, at + part.length - 1];
        if (LABEL.test(name)) label = text.slice(start, Math.min(end, start + 80));
        out.push({ column: label && /value$/i.test(name) ? label : name, start, end });
      } else if (depth === 0 && /\S/.test(part)) break; // the rows are over
      at += part.length;
    }
    INSERT.lastIndex = Math.max(at, INSERT.lastIndex);
  }
  return out;
}
