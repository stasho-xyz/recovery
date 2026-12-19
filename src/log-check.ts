import { endpointRefusal, originOf } from "./http.js";
import { anchorAbove, anchorRootFault, grownNote } from "./log-anchor.js";
import {
  anchorMismatch,
  behindLog,
  entryMissing,
  logMismatch,
  notMade,
  recordMissing,
} from "./log-check-warnings.js";
import { type Fetched, type Run, type Stop, messageOf, pacer } from "./log-fetch.js";
import { type Found, foldLog, heldLines } from "./log-fold.js";
import { type Head, checkHead, readHead } from "./log-head.js";
import { type StartRead, readStart } from "./log-start.js";
import type { OwnerExportFile } from "./owner-export.js";
import type { KeyState } from "./owner-export-keys.js";
import type { NewestAnchor } from "./solana-anchor.js";
import type { RecoveryWarning } from "./types.js";

/**
 * The check of an owner's export against the public log (spec 2026-12-19-owner-export-log-check
 * § 4.1 and § 4.1a): the log's entries up to its own checkpoint, folded to the file's checkpoint's
 * root at the file's size and to the log's checkpoint's root at its own, then counted against the
 * file's lines; the log's checkpoint held to the file's key chain continued; and the start
 * state's deployments against the file's export lines; and the newest anchor a log key paid for,
 * read before the log, held to the log served (`log-anchor.ts`). Every answer of the log is
 * hostile: sizes are capped, each request has a time limit and the whole check one, requests are
 * paced, no redirect is followed, and of an entry that is not the owner's, a key record or genesis
 * only its leaf hash is used.
 */

export const DEFAULT_LOG = "https://api.stasho.xyz/records-log";
/** The largest checkpoint size read: 65,536 full bundles. */
export const MAX_LOG_SIZE = 16_777_216;

/**
 * What the check found. `checked` names the file's checkpoint size (`size`) and the size of the
 * log's own checkpoint it was read to (`head`). The warnings of `failed` are `LOG_MISMATCH`,
 * `EXPORT_ENTRY_MISSING`, `EXPORT_RECORD_MISSING` and `EXPORT_BEHIND_LOG`, with a
 * `LOG_UNCHECKED` beside them when a step could not be made. Each answer carries how much was
 * fetched from the log (`fetched`).
 */
export type LogCheck = Verdict & { fetched: Fetched };

/** What the check found, before what it fetched is added. */
type Verdict =
  | {
      result: "checked";
      origin: string;
      size: number;
      head: number;
      lastEntry: number | null;
      /** Whether a newest anchor was given and held to the log served. */
      anchor: "read" | "none";
    }
  | { result: "unchecked"; reason: string }
  | { result: "failed"; warnings: RecoveryWarning[] };

const DEFAULT_TIMEOUT_MS = 30_000;
/** The time the whole check may take by default: past it, the check is not made. */
export const DEFAULT_CHECK_LIMIT_MS = 10 * 60_000;
const HEX_64 = /^[0-9a-f]{64}$/;

/** A run of the check: its requests, its clock, and what an unmade check adds to its reason. */
type CheckRun = Run & { now: () => number; grown: string | null };

function unreadable(run: CheckRun, reason: string): Verdict {
  const said = `the public log at ${run.origin} could not be read: ${reason}`;
  return { result: "unchecked", reason: run.grown === null ? said : `${said}. ${run.grown}` };
}

/** A fold or read that stopped: unreadable, or, for a complete answer of another log, failed. */
function stopped(run: CheckRun, stop: Stop): Verdict {
  if (stop.kind === "unusable") return unreadable(run, stop.reason);
  return { result: "failed", warnings: [logMismatch(run, stop.reason)] };
}

type CheckArgs = Parameters<typeof checkAgainstLog>[0];

/** Why the check is not made with these arguments, before any request; null when it is. */
function refusalOf(a: CheckArgs): string | null {
  const why = endpointRefusal(a.logUrl, { query: false });
  if (why !== null) return `the log's address is refused: ${why}`;
  const { size, root } = a.checkpoint;
  if (!Number.isSafeInteger(size) || size < 1) {
    return `the file's checkpoint covers no entry of the log (size ${size})`;
  }
  if (size > MAX_LOG_SIZE) {
    return `the file's checkpoint states ${size} entries, over this tool's cap of ${MAX_LOG_SIZE}`;
  }
  if (!HEX_64.test(root)) return "the file's checkpoint has no root to compare";
  if (!HEX_64.test(a.genesisStart)) return "the file's genesis commits to no start state";
  return anchorRefusal(a.anchor);
}

/** Why the anchor given is not one, or null. */
function anchorRefusal(anchor: NewestAnchor | null): string | null {
  if (anchor === null) return null;
  const sized = Number.isSafeInteger(anchor.size) && anchor.size >= 0;
  return sized && HEX_64.test(anchor.root) ? null : "the anchor given is not a size and a root";
}

/** Why the log's checkpoint cannot be read to: behind the file's, or over the cap; else null. */
function headRefusal(head: Head, fileSize: number): string | null {
  if (head.size < fileSize) {
    return (
      `the log served is behind this file: its checkpoint covers ${head.size} entries, ` +
      `this file's ${fileSize}`
    );
  }
  if (head.size > MAX_LOG_SIZE) {
    return `its checkpoint states ${head.size} entries, over this tool's cap of ${MAX_LOG_SIZE}`;
  }
  return null;
}

/** Why the fold's roots are not the file's checkpoint's and the log's own; or null. */
function rootsFault(roots: ReadonlyMap<number, string>, a: CheckArgs, head: Head): string | null {
  const { size, root } = a.checkpoint;
  const atFile = roots.get(size);
  if (atFile !== root)
    return `its first ${size} entries hash to the root ${atFile}, not to ${root}`;
  const atHead = roots.get(head.size);
  if (atHead !== head.root) {
    return (
      `its ${head.size} entries hash to the root ${atHead}, not to ${head.root}, ` +
      "the root of its own checkpoint"
    );
  }
  return null;
}

/** The failures found, and the steps that could not be made, as each step ends. */
type Report = { warnings: RecoveryWarning[]; unmade: string[] };

/**
 * Step 3 of § 4.1a and step 4: the log's checkpoint held to the key chain continued past the
 * file's, then the owner's entries above the file's checkpoint. At the file's own size the log
 * served is the file's tree, which its checkpoint already holds to a log key.
 */
async function headStep(
  run: CheckRun,
  report: Report,
  a: CheckArgs,
  at: { head: Head; found: Found },
) {
  const { head, found } = at;
  const size = a.checkpoint.size;
  if (head.size === size) return;
  const signed = await checkHead(run, { keys: a.keys, records: found.keyRecords, head });
  if (signed === "signed") {
    if (found.behind.count === 0) return;
    report.warnings.push(behindLog(run, found.behind, { file: size, head: head.size }));
  } else if (signed.kind === "mismatch") {
    report.warnings.push(logMismatch(run, signed.reason));
  } else {
    report.unmade.push(signed.reason);
  }
}

function startStep(run: CheckRun, report: Report, start: StartRead): void {
  if (start.kind === "mismatch") report.warnings.push(logMismatch(run, start.reason));
  else if (start.kind === "unusable") report.unmade.push(start.reason);
  else if (start.lacking.length > 0) report.warnings.push(recordMissing(run, start.lacking));
}

/** The answer once every step has ended. */
function verdict(run: CheckRun, report: Report, checked: Verdict): Verdict {
  const { warnings, unmade } = report;
  if (warnings.length > 0) {
    const extra = unmade.length > 0 ? [notMade(run, unmade)] : [];
    return { result: "failed", warnings: [...warnings, ...extra] };
  }
  return unmade.length > 0 ? unreadable(run, unmade.join("; ")) : checked;
}

/** The steps after the fold held both roots: what the file lacks, the head, the start state. */
async function judge(run: CheckRun, a: CheckArgs, head: Head, found: Found): Promise<Verdict> {
  const report: Report = { warnings: [], unmade: [] };
  if (found.missing > 0) report.warnings.push(entryMissing(run, found));
  await headStep(run, report, a, { head, found });
  const owner = a.address.toLowerCase();
  const { genesisStart, file } = a;
  startStep(run, report, await readStart(run, { file, owner, genesisStart, erased: found.erased }));
  const size = a.checkpoint.size;
  const anchor: "read" | "none" = a.anchor === null ? "none" : "read";
  const checked = { origin: run.origin, size, head: head.size, lastEntry: found.last, anchor };
  return verdict(run, report, { result: "checked", ...checked });
}

/**
 * The answer when the newest anchor is above the log served: another log once the anchor is past
 * the publish grace, else not made yet; null when there is no such anchor.
 */
function anchorStep(
  run: CheckRun,
  anchor: NewestAnchor | null,
  head: Head,
  fetchedAt: number,
): Verdict | null {
  if (anchor === null) return null;
  const above = anchorAbove({ origin: run.origin, anchor, head: head.size, fetchedAt });
  if (above === null) return null;
  if (above.kind === "unpublished") return { result: "unchecked", reason: above.reason };
  return { result: "failed", warnings: [{ code: "LOG_MISMATCH", detail: above.detail }] };
}

async function checkRun(run: CheckRun, a: CheckArgs): Promise<Verdict> {
  const read = await readHead(run);
  if (read.kind !== "head") return unreadable(run, read.reason);
  const { head } = read;
  const fetchedAt = run.now();
  const refused = headRefusal(head, a.checkpoint.size);
  if (refused !== null) return unreadable(run, refused);
  const ahead = anchorStep(run, a.anchor, head, fetchedAt);
  if (ahead !== null) return ahead;
  const held = heldLines(a.file);
  const wanted = { owner: a.address.toLowerCase(), held, below: a.checkpoint.size };
  const sizes = [a.checkpoint.size, head.size, a.anchor?.size ?? head.size];
  const folded = await foldLog(run, wanted, head.size, sizes);
  if (folded.kind !== "folded") return stopped(run, folded);
  const fault = rootsFault(folded.roots, a, head);
  if (fault !== null) return stopped(run, { kind: "mismatch", reason: fault });
  const unanchored = a.anchor === null ? null : anchorRootFault(a.anchor, folded.roots);
  if (unanchored !== null) return { result: "failed", warnings: [anchorMismatch(run, unanchored)] };
  return judge(run, a, head, folded.found);
}

/**
 * Checks an owner's export against the public log (spec 2026-12-19-owner-export-log-check § 4.1
 * and § 4.1a), to the log's own checkpoint. Sends no header, key or address: only `GET`s of the
 * log's `checkpoint`, its entry bundles (`IN_FLIGHT` at a time), the bodies of the key records
 * after the file's checkpoint (`MAX_NEW_KEY_RECORDS` at most) and `start-state.json`, at most
 * `REQUESTS_PER_SECOND` a second. Read check 7's newest anchor first, and pass it as `anchor`:
 * the log anchors a checkpoint before it publishes it, so an anchor read after the log would be
 * above the log served at every publish.
 *
 * Args:
 *   a.file: The file as read.
 *   a.address: The wallet the run recovers, in any case.
 *   a.checkpoint: The size and root of the file's checkpoint, held to a log key already.
 *   a.genesisStart: The SHA-256 the file's genesis entry commits the start state to.
 *   a.keys: Where the file's key chain stands at its checkpoint (`keyStateAt`).
 *   a.anchor: Check 7's `newest`, read before this call; null when none was read.
 *   a.logUrl: The log's address (`DEFAULT_LOG` unless the owner names another).
 *   a.fetchImpl: The fetch to send the requests with.
 *   a.timeoutMs: The time limit of each request and its body, 30 seconds by default.
 *   a.limitMs: The time limit of the whole check, `DEFAULT_CHECK_LIMIT_MS` by default.
 *   a.now: The clock, in Unix ms (`Date.now` by default).
 *   a.sleep: Waits the pacing asks for (a timer by default).
 *
 * Returns:
 *   `checked` with the log's origin, the file's checkpoint size, the log's (`head`), the owner's
 *   last entry and whether an anchor was held (`anchor`), when the log's entries fold to the
 *   roots of both checkpoints and of the anchor within them, the log's checkpoint, when above the
 *   file's, is signed by a log key in force at its size (the file's key chain continued by the
 *   key records above it), and the file holds every entry of the owner's, every key record and
 *   genesis below its checkpoint, every deployment of the owner's from before the log, and the
 *   log holds no entry of the owner's above it. `failed` with `LOG_MISMATCH` alone when a
 *   complete answer is another tree (a bundle of another width, another root, a log behind an
 *   anchor older than `ANCHOR_PUBLISH_GRACE_MS`); else with what was found: `LOG_MISMATCH` (a
 *   checkpoint no key in force signed, a key record the chain refuses, a start state of another
 *   hash), `EXPORT_ENTRY_MISSING`, `EXPORT_BEHIND_LOG`, `EXPORT_RECORD_MISSING`, and
 *   `LOG_UNCHECKED` naming a step that could not be made. `unchecked` with the reason when an
 *   answer could not be used and nothing was found, the log served is behind the file or has not
 *   yet published what it anchored, or the check ran past `limitMs`; its reason says when the
 *   anchor shows the log has grown since the file's checkpoint. Every answer carries `fetched`:
 *   the requests sent to the log and the bytes of the answers read. Never throws.
 */
export async function checkAgainstLog(a: {
  file: OwnerExportFile;
  address: string;
  checkpoint: { size: number; root: string };
  genesisStart: string;
  keys: KeyState;
  anchor: NewestAnchor | null;
  logUrl: string;
  fetchImpl: typeof fetch;
  timeoutMs?: number;
  limitMs?: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
}): Promise<LogCheck> {
  const fetched: Fetched = { requests: 0, bytes: 0 };
  const answer = (verdict: Verdict): LogCheck => ({ ...verdict, fetched: { ...fetched } });
  try {
    const args: CheckArgs = { ...a, anchor: a.anchor ?? null };
    const refusal = refusalOf(args);
    if (refusal !== null) return answer({ result: "unchecked", reason: refusal });
    return answer(await limited(args, fetched));
  } catch (error) {
    const reason = `the check against the public log broke off: ${messageOf(error)}`;
    return answer({ result: "unchecked", reason });
  }
}

/**
 * The check, under the time limit of the whole check, its requests aborted when it ends; what it
 * fetches is counted in `fetched`.
 */
async function limited(a: CheckArgs, fetched: Fetched): Promise<Verdict> {
  const stop = new AbortController();
  const now = a.now ?? Date.now;
  const sleep = a.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const run: CheckRun = {
    logUrl: a.logUrl,
    origin: originOf(a.logUrl),
    fetchImpl: a.fetchImpl,
    timeoutMs: a.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    stop: stop.signal,
    pace: pacer(now, sleep),
    fetched,
    now,
    grown: grownNote(a.anchor, a.checkpoint.size),
  };
  const limitMs = a.limitMs ?? DEFAULT_CHECK_LIMIT_MS;
  let timer: ReturnType<typeof setTimeout> | undefined;
  const limit = new Promise<Verdict>((done) => {
    const said = `the check did not end within ${limitMs / 1000} s`;
    timer = setTimeout(() => done(unreadable(run, said)), limitMs);
  });
  try {
    return await Promise.race([checkRun(run, a), limit]);
  } catch (error) {
    return unreadable(run, `the check broke off: ${messageOf(error)}`);
  } finally {
    clearTimeout(timer);
    stop.abort();
  }
}
