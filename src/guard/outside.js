// Decides whether a tool result came from the internet. Only such text may go to Jev.
// When it is unclear, the text counts as local and stays on this machine.
import { commands } from './shell.js';

/** Is this a web address on the internet, and not a file, this machine or a private network? */
function isPublic(address) {
  let url;
  try { url = new URL(String(address)); } catch { return false; }
  const host = url.hostname.replace(/\.$/, '');
  return /^https?:$/.test(url.protocol) && /^[\w-]+(?:\.[\w-]+)+$/.test(host)
    && !/^(?:0|10|127|169\.254|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.|\.(?:local|localhost|localdomain|internal|intranet|lan|home|corp|test)$/.test(host);
}

// Programs that only pass on what they get from the pipe: [words that are not a file, options, options that take a value].
const COUNT = /^-[nc]?[-+]?\d+$/;
const FILTERS = {
  cat: [0, /^-[A-Za-z]+$/], wc: [0, /^-[clmwL]+$/], uniq: [0, /^-[cdiu]+$/], sort: [0, /^-[bdfghnruV]+$/, /^-k$/],
  head: [0, COUNT, /^-[nc]$/], tail: [0, COUNT, /^-[nc]$/], cut: [0, /^-[dfcb].+|^-s$/, /^-[dfcb]$/], tr: [2, /^-[cdsC]+$/],
  jq: [1, /^-[acejrsMCS]+$/], grep: [1, /^-[aivnowcEFPqhsx]+$|^-[ABCm]\d+$/, /^-[ABCm]$/], sed: [1, /^-[nEr]+$/],
};
// jq can read settings and other files, and sed can read files.
const READS = { jq: /(?<![.\w])env\b|\$ENV|\b(?:import|include)\b/, sed: /^(?![\d,$]*[pdq]$)/ };

function filters(c, name) {
  if (!c.at) return false;
  if (/^python3?$/.test(name)) return c.words.slice(1).join(' ') === '-m json.tool';
  if (!Object.hasOwn(FILTERS, name)) return false;
  const [allowed, plain, valued] = FILTERS[name];
  const rest = [];
  for (let i = 1; i < c.words.length; i++) {
    const w = c.words[i];
    if (valued?.test(w)) i++;
    else if (!/^-./.test(w)) rest.push(w);
    else if (!plain.test(w)) return false;
  }
  return rest.length <= allowed && !rest.some((w) => READS[name]?.test(w));
}

// Options that read a local file or socket, and words that are not known before the command runs.
const LOCAL_WORD = /\bfile:|^(?:-\w|--[\w-]+=)?@|=@|^\$|^(?:localhost|127\.|\[?::1)|^--(?:config|upload-file|unix-socket|abstract-unix-socket|input|input-file|trace)/i;
const LOCAL_OPTION = { curl: /^-[^-XHdoAeuw]*[KT]/, wget: /^-[a-zA-Z]*i/ };

function fetches({ words }, name) {
  if (words.some((w) => LOCAL_WORD.test(w) || LOCAL_OPTION[name]?.test(w))) return false;
  if (name === 'gh') return /^(?:api|search|(?:pr|issue|release|repo|run|gist) (?:view|list|diff|checks))\b/.test(words.slice(1, 3).join(' ')) && !words.some((w) => READS.jq.test(w));
  const urls = words.filter((w) => /^[a-z][a-z\d+.-]*:\/\//i.test(w));
  return /^(?:curl|wget)$/.test(name) && urls.length > 0 && urls.every(isPublic);
}

function fromInternet(line) {
  const all = commands(line);
  let fetched = false;
  for (const c of all) {
    const name = c.words[0].split('/').pop();
    if (c.env.via || c.redirects.some((r) => r.op.startsWith('<'))) return false;
    if (fetches(c, name)) fetched = true;
    else if (!filters(c, name) && !(/^(?:echo|cd|true|=)$/.test(name) && c.words.every((w) => /^[\w .,:=\/-]*$/.test(w)))) return false;
  }
  return fetched;
}

const SERVICES = /(?:^|[-_])(?:github|gitlab|exa|tavily|perplexity|context7|deepwiki|(?:web|brave|google|bing)[-_]?search)(?:$|[-_])/i;
const BROWSERS = /fetch|web|brows|playwright|puppeteer|chrome|crawl|scrap/i;
const LOCAL_ARG = /^\s*(?:[\/~]|\.\.?\/|[a-z]:\\)|\bfile:/i;

function fromServer(tool, values, text) {
  const server = tool.split('__')[1] ?? '';
  if (/file|local|desktop|shell/i.test(server) || values.some((v) => LOCAL_ARG.test(v))) return false;
  const urls = values.filter((v) => /^\s*https?:/i.test(v));
  if (SERVICES.test(server)) return urls.every(isPublic);
  // A browser can show local pages too, so the address must be known.
  for (const m of text.matchAll(/\bPage URL: {0,5}(\S{1,2000})/g)) urls.push(m[1]);
  return BROWSERS.test(server) && urls.length > 0 && urls.every(isPublic);
}

/** `values` are the strings in the tool's input. */
export function isOutside(tool, args, values, text) {
  if (tool === 'WebSearch') return true;
  if (tool === 'WebFetch') return isPublic(args.url);
  if (tool.startsWith('mcp__')) return fromServer(tool, values, text);
  return /^(?:Bash|Monitor)$/.test(tool) && fromInternet(String(args.command ?? ''));
}
