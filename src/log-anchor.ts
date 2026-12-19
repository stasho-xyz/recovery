import { ANCHOR_NEXT } from "./log-check-warnings.js";
import type { NewestAnchor } from "./solana-anchor.js";

/**
 * The newest anchor a log key paid for, read before the log, as a witness of how far the log
 * runs (spec 2026-12-19-owner-export-log-check § 4.1a step 5). The log anchors a checkpoint before
 * it publishes it, so an anchor above the log served is the log's next checkpoint until it is
 * older than `ANCHOR_PUBLISH_GRACE_MS`; an anchor within the log served must have its root.
 */

/**
 * How long after its anchor the log may still not serve a checkpoint: the checkpointer's debounce
 * and retry (5 minutes each) with room for a deploy that stopped it with a memo in flight.
 */
export const ANCHOR_PUBLISH_GRACE_MS = 15 * 60_000;

function isoOfSeconds(seconds: number | null): string {
  if (seconds === null) return "at a time the RPC did not give";
  const ms = seconds * 1000;
  return Math.abs(ms) <= 8.64e15 ? `at ${new Date(ms).toISOString()}` : `at ${seconds} (Unix s)`;
}

function isoOfMs(ms: number): string {
  return Math.abs(ms) <= 8.64e15 ? new Date(ms).toISOString() : `${ms} (Unix ms)`;
}

/** What the tool compared when `anchor` is above the `head` entries the log at `origin` served. */
type Above = { origin: string; anchor: NewestAnchor; head: number; fetchedAt: number };

function behindItsAnchor(a: Above, blockTime: number): string {
  const anchoredAt = isoOfMs(blockTime * 1000);
  const minutes = Math.floor((a.fetchedAt - blockTime * 1000) / 60_000);
  return (
    `The public log at ${a.origin} served a checkpoint of ${a.head} entries, and its log key ` +
    `anchored a log of ${a.anchor.size} entries on Solana, in a block of ${anchoredAt} (the ` +
    `block's time). This computer's clock read ${isoOfMs(a.fetchedAt)} when the checkpoint ` +
    `was fetched, ${minutes} minutes later, more than the ` +
    `${ANCHOR_PUBLISH_GRACE_MS / 60_000} minutes the log may take to publish what it anchored: ` +
    "the log served is behind its own anchor. A computer clock that runs fast gives this result " +
    "too: check this computer's clock. This rests on the answer of the Solana RPC the anchor " +
    `check asked, and on the log at ${a.origin}. ${ANCHOR_NEXT}`
  );
}

function notPublishedYet(a: Above): string {
  const { blockTime } = a.anchor;
  const ago =
    blockTime === null
      ? "at a time the RPC did not give"
      : `${Math.max(0, Math.floor((a.fetchedAt - blockTime * 1000) / 60_000))} minutes ago by ` +
        "this computer's clock";
  return (
    `the log key of the public log at ${a.origin} anchored a log of ${a.anchor.size} entries ` +
    `on Solana ${ago}, and the log served a checkpoint of ${a.head} entries: it has not ` +
    "published that checkpoint yet. Try again in a few minutes; if it stays so, the log served " +
    "is behind its own anchor"
  );
}

/**
 * The answer when the anchor is above the log served, fetched at `fetchedAt` (Unix ms, this
 * computer's clock): the `LOG_MISMATCH` detail when the anchor's block time is older than the
 * grace, else the reason the check is not made; null when the anchor is within the log served.
 */
export function anchorAbove(
  a: Above,
): { kind: "mismatch"; detail: string } | { kind: "unpublished"; reason: string } | null {
  if (a.anchor.size <= a.head) return null;
  const { blockTime } = a.anchor;
  const age = blockTime === null ? null : a.fetchedAt - blockTime * 1000;
  if (blockTime !== null && age !== null && age > ANCHOR_PUBLISH_GRACE_MS) {
    return { kind: "mismatch", detail: behindItsAnchor(a, blockTime) };
  }
  return { kind: "unpublished", reason: notPublishedYet(a) };
}

/** Why the fold's root at the anchor's size is not the anchor's root, or null. */
export function anchorRootFault(
  anchor: NewestAnchor,
  roots: ReadonlyMap<number, string>,
): string | null {
  const root = roots.get(anchor.size);
  if (root === undefined || root === anchor.root) return null;
  return (
    `its first ${anchor.size} entries hash to the root ${root}, not to ${anchor.root}, the root ` +
    "its key anchored on Solana at that size"
  );
}

/** The sentence an unmade check gains when the log's key anchored more than the file covers. */
export function grownNote(anchor: NewestAnchor | null, fileSize: number): string | null {
  if (anchor === null || anchor.size <= fileSize) return null;
  return (
    `The log's key anchored a log of ${anchor.size} entries on Solana ` +
    `${isoOfSeconds(anchor.blockTime)}, more than this file's checkpoint of ${fileSize}: the ` +
    "log has grown since the file's checkpoint, and your newest records may be missing from it."
  );
}
