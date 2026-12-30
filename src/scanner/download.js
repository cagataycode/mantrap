export const MAX_DOWNLOAD = 100 * 1024 * 1024;

/** Fetch an address, with two more tries when the server is busy or the connection fails. */
export async function get(url, opts = {}) {
  let last;
  for (let i = 0; i < 3; i++) {
    try {
      const res = await fetch(url, { ...opts, signal: AbortSignal.timeout(30_000) });
      if (res.ok) return res;
      last = new Error(`${res.status} from ${url}`);
      if (res.status < 500 && res.status !== 429) break;
    } catch (e) { last = e; }
    await new Promise((r) => setTimeout(r, 300 * 2 ** i));
  }
  throw last;
}
