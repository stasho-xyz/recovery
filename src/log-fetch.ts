import { readCapped, under } from "./http.js";

/**
 * The log check's requests (spec 2026-12-19-owner-export-log-check § 4.4): every answer of the
 * log is hostile, so each request follows no redirect, has a time limit for its answer and its
 * body, reads at most a stated number of bytes, and never throws.
 */

/** How much a check fetched from the log: its requests, and the bytes of the answers it read. */
export type Fetched = { requests: number; bytes: number };

export type Run = {
  logUrl: string;
  origin: string;
  fetchImpl: typeof fetch;
  timeoutMs: number;
  /** Aborted when the check ends, so that no request outlives it. */
  stop: AbortSignal;
  /** Waits for the request's turn under `REQUESTS_PER_SECOND`. */
  pace: () => Promise<void>;
  /** Counted by `get` as the requests are sent and their answers read. */
  fetched: Fetched;
};

/** The most requests a second: 480 a minute, under the mirror's 600 a minute an address. */
export const REQUESTS_PER_SECOND = 8;

/**
 * A turn for each request, `1000 / REQUESTS_PER_SECOND` ms apart on `now`, waited out with
 * `sleep`. Each caller takes its turn when it calls, so callers in flight together are spaced.
 */
export function pacer(now: () => number, sleep: (ms: number) => Promise<void>) {
  const gap = 1000 / REQUESTS_PER_SECOND;
  let next = Number.NEGATIVE_INFINITY;
  return async (): Promise<void> => {
    const at = Math.max(now(), next);
    next = at + gap;
    const wait = at - now();
    if (wait > 0) await sleep(wait);
  };
}

/** An answer that could not be used, and why. */
export type Unusable = { kind: "unusable"; reason: string };
/** An answer that could not be used, or a complete answer that is another log. */
export type Stop = Unusable | { kind: "mismatch"; reason: string };

export function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/** `work`, rejected with the signal's reason once `signal` aborts. */
function abortable<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const onAbort = () => reject(signal.reason);
    if (signal.aborted) return onAbort();
    signal.addEventListener("abort", onAbort, { once: true });
    work.then(resolve, reject).finally(() => signal.removeEventListener("abort", onAbort));
  });
}

function failureOf(error: unknown, signal: AbortSignal, timeoutMs: number): string {
  if (signal.aborted && (signal.reason as Error | undefined)?.name === "TimeoutError") {
    return `no answer within ${timeoutMs / 1000} s`;
  }
  if (error instanceof RangeError) return error.message;
  const cause = error instanceof Error && error.cause !== undefined;
  const why = cause ? ` (${messageOf((error as Error).cause)})` : "";
  return `the request failed: ${messageOf(error)}${why}`;
}

/** The body of `path` under the log, read up to `max` bytes, or why it could not be used. */
export async function get(
  run: Run,
  path: string,
  max: number,
): Promise<{ bytes: Buffer } | Unusable> {
  await run.pace();
  run.fetched.requests += 1;
  const signal = AbortSignal.any([run.stop, AbortSignal.timeout(run.timeoutMs)]);
  try {
    const request = run.fetchImpl(under(run.logUrl, path), { redirect: "error", signal });
    const response = await abortable(request, signal);
    if (response.status !== 200) {
      await response.body?.cancel();
      if (response.status === 429) {
        const reason = `${path} answered HTTP 429: the log is limiting requests; try again later`;
        return { kind: "unusable", reason };
      }
      return { kind: "unusable", reason: `${path} answered HTTP ${response.status}` };
    }
    const bytes = await abortable(readCapped(response, max), signal);
    run.fetched.bytes += bytes.length;
    return { bytes };
  } catch (error) {
    return { kind: "unusable", reason: `${path}: ${failureOf(error, signal, run.timeoutMs)}` };
  }
}
