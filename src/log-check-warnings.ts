import type { RecoveryWarning } from "./types.js";

/**
 * The texts of the log check's failures: what the file lacks, or that the log served is another,
 * and the origin the check rests on.
 */

/** The most positions or hashes one warning lists; the rest are counted. */
export const LISTED = 20;
const START_STATE = "start-state.json";

function listOf(items: readonly (string | number)[], total: number): string {
  const rest = total - items.length;
  return items.join(", ") + (rest > 0 ? `, and ${rest} more` : "");
}

/** What the owner can do about a `LOG_MISMATCH` of the file's checkpoint. */
const MISMATCH_NEXT =
  "Check the address given to --log, or run with --offline to leave the log and the anchor " +
  "unchecked.";

/** What the owner can do about a `LOG_MISMATCH` of the log served against its own anchor. */
export const ANCHOR_NEXT =
  "Run the check again later, or name another Solana RPC with --solana-rpc if this one may be " +
  "wrong; --offline leaves the log and the anchor unchecked.";

export function logMismatch(run: { origin: string }, reason: string): RecoveryWarning {
  return {
    code: "LOG_MISMATCH",
    detail:
      `The public log at ${run.origin} does not match this file's checkpoint: ${reason}. ` +
      "Either this file was not cut from the log that address serves, or that address serves " +
      `another log; the file could not be checked against it. ${MISMATCH_NEXT}`,
  };
}

/** The log served folds to the file's checkpoint, but not to the root its key anchored. */
export function anchorMismatch(run: { origin: string }, reason: string): RecoveryWarning {
  return {
    code: "LOG_MISMATCH",
    detail:
      `The public log at ${run.origin} does not agree with its own anchor on Solana: ` +
      `${reason}. The log served and the anchor its key paid for give two histories at that ` +
      "size. This rests on the answer of the Solana RPC the anchor check asked, and on the log " +
      `at that address. ${ANCHOR_NEXT}`,
  };
}

export function entryMissing(
  run: { origin: string },
  found: { listed: readonly number[]; missing: number },
): RecoveryWarning {
  const n = found.missing;
  return {
    code: "EXPORT_ENTRY_MISSING",
    detail:
      `This file lacks ${n} ${n === 1 ? "entry" : "entries"} of the public log at ${run.origin}, ` +
      `or holds ${n === 1 ? "it" : "them"} with other bytes: ${listOf(found.listed, n)}. ` +
      "Each is an entry of yours, a key record or the log's genesis, which the file must hold. " +
      "This rests on the entries that address served, which match the file's checkpoint.",
  };
}

export function recordMissing(
  run: { origin: string },
  lacking: readonly string[],
): RecoveryWarning {
  const n = lacking.length;
  return {
    code: "EXPORT_RECORD_MISSING",
    detail:
      `This file lacks ${n} ${n === 1 ? "deployment" : "deployments"} of yours from before the ` +
      `log started that the public log at ${run.origin} lists, and no erase entry of yours ` +
      `names ${n === 1 ? "it" : "them"}: ${listOf(lacking.slice(0, LISTED), n)}. This rests on ` +
      `the ${START_STATE} that address served, which matches the hash the log's genesis ` +
      "commits to.",
  };
}

/** A time in Unix milliseconds as an ISO string, else the number as given. */
function isoOf(ms: number): string {
  return Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : `${ms} (Unix milliseconds)`;
}

/** The owner's entries the log took after the file's checkpoint. */
export type Behind = { listed: number[]; count: number; at: number | null };

export function behindLog(
  run: { origin: string },
  behind: Behind,
  sizes: { file: number; head: number },
): RecoveryWarning {
  const n = behind.count;
  const newest = behind.at === null ? "" : `, the newest taken by the log at ${isoOf(behind.at)}`;
  return {
    code: "EXPORT_BEHIND_LOG",
    detail:
      `This file is older than your newest records: the public log at ${run.origin} holds ` +
      `${n} ${n === 1 ? "entry" : "entries"} of yours after this file's checkpoint of ` +
      `${sizes.file} entries${newest}: ${listOf(behind.listed, n)}. This rests on the entries ` +
      `that address served, to its own checkpoint of ${sizes.head} entries, signed by a log key ` +
      "in force at that size.",
  };
}

/** Steps of the check that were not made beside failures that were found. */
export function notMade(run: { origin: string }, reasons: readonly string[]): RecoveryWarning {
  return {
    code: "LOG_UNCHECKED",
    detail:
      `Part of the check against the public log at ${run.origin} was not made: ` +
      `${reasons.join("; ")}. The failures reported beside this stand; what that part would ` +
      "have shown is not known.",
  };
}
