/** The hosts a plain-http endpoint may name: the owner's own machine. */
const LOCAL_HOSTS: ReadonlySet<string> = new Set(["localhost", "127.0.0.1", "[::1]"]);

/**
 * Why `raw` is refused as an endpoint the tool sends a request to, or null when it is not: an
 * https URL, or http on the owner's own machine, with no user name, password or fragment in it.
 * A query is refused unless `query` allows it: a base the tool adds a path to cannot keep one,
 * while an RPC URL is asked as given (some providers put their key in the query).
 */
export function endpointRefusal(raw: string, opts: { query: boolean }): string | null {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return "it is not a URL";
  }
  return partRefusal(url, raw, opts.query) ?? schemeRefusal(url);
}

function partRefusal(url: URL, raw: string, query: boolean): string | null {
  if (url.username !== "" || url.password !== "") return "it carries a user name or password";
  if (raw.includes("#")) return "it carries a fragment (#)";
  if (!query && raw.includes("?")) return "it carries a query (?)";
  return null;
}

function schemeRefusal(url: URL): string | null {
  if (url.protocol === "https:") return null;
  if (url.protocol === "http:" && LOCAL_HOSTS.has(url.hostname)) return null;
  return "it is not an https URL (plain http is allowed on localhost only)";
}

/**
 * `path` under the base URL `base`, the base's own path kept: `https://h/base` and
 * `api/owner-export` give `https://h/base/api/owner-export`.
 */
export function under(base: string, path: string): string {
  return new URL(path, base.endsWith("/") ? base : `${base}/`).href;
}

/** The origin of an endpoint `endpointRefusal` accepted: what the tool prints of it. */
export function originOf(raw: string): string {
  return new URL(raw).origin;
}

/**
 * The body of `response`, read up to `max` bytes.
 *
 * Throws:
 *   RangeError when the body is longer than `max` bytes; the rest of it is not read.
 */
export async function readCapped(response: Response, max: number): Promise<Buffer> {
  const body = response.body;
  if (body === null) return Buffer.alloc(0);
  const chunks: Buffer[] = [];
  let length = 0;
  for await (const chunk of body) {
    length += chunk.length;
    if (length > max) throw new RangeError(`the answer is over ${max} bytes`);
    chunks.push(Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}
