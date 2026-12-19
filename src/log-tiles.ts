import { createHash } from "node:crypto";
import { nodeHash } from "./log-proof.js";

/**
 * A port of `@stasho/records-log`'s entry bundle reader and bundle paths (`tiles.ts`) and of its
 * RFC 6962 root (`merkle.ts`), folded one leaf at a time: this tool is published alone and
 * imports no workspace package. `apps/backend/tests/recovery-log-tiles.test.ts` holds the two
 * equal.
 */

/** Entries in a full entry bundle (C2SP tlog-tiles). */
export const BUNDLE_WIDTH = 256;

const HEX_64 = /^[0-9a-f]{64}$/;
/** The root of a tree with no leaves: SHA-256 of no bytes. */
const EMPTY_ROOT = createHash("sha256").digest("hex");

function checkInteger(name: string, value: number, min: number, max: number): void {
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new RangeError(`${name} must be an integer from ${min} to ${max}, got ${value}`);
  }
}

/** `<N>[.p/<W>]`: the index as zero-padded 3-digit elements, `x`-prefixed but the last. */
function indexPath(index: number, width: number | undefined): string {
  checkInteger("tile index", index, 0, Number.MAX_SAFE_INTEGER);
  if (width !== undefined) checkInteger("tile width", width, 1, BUNDLE_WIDTH);
  let rest = Math.floor(index / 1000);
  let path = String(index % 1000).padStart(3, "0");
  while (rest > 0) {
    path = `x${String(rest % 1000).padStart(3, "0")}/${path}`;
    rest = Math.floor(rest / 1000);
  }
  return width === undefined || width === BUNDLE_WIDTH ? path : `${path}.p/${width}`;
}

/**
 * Path of an entry bundle, relative to the log prefix: `tile/entries/<N>[.p/<W>]`, as the
 * package's `entriesPath`.
 *
 * Args:
 *   index: Bundle index: bundle N holds entries 256 * N to 256 * N + 255.
 *   width: Entries in a partial bundle, 1 to 255; 256 or omitted is a full bundle.
 *
 * Throws:
 *   RangeError on a negative or non-integer index, or a width outside 1 to 256.
 */
export function entriesPath(index: number, width?: number): string {
  return `tile/entries/${indexPath(index, width)}`;
}

/**
 * The entries of a bundle, each behind its big-endian uint16 length, as copies: later changes
 * to `bytes` do not reach them.
 *
 * Throws:
 *   RangeError on a truncated length prefix or entry, or more than 256 entries.
 */
export function decodeBundle(bytes: Uint8Array): Uint8Array[] {
  const entries: Uint8Array[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (entries.length === BUNDLE_WIDTH) {
      throw new RangeError(`bundle holds more than ${BUNDLE_WIDTH} entries`);
    }
    const high = bytes[offset];
    const low = bytes[offset + 1];
    if (high === undefined || low === undefined) {
      throw new RangeError(`bundle truncated in the length prefix at byte ${offset}`);
    }
    const start = offset + 2;
    const end = start + ((high << 8) | low);
    if (end > bytes.length) {
      throw new RangeError(`bundle truncated in entry ${entries.length} at byte ${start}`);
    }
    entries.push(new Uint8Array(bytes.subarray(start, end)));
    offset = end;
  }
  return entries;
}

/**
 * Folds leaf hashes, in order, into the RFC 6962 root of the leaves given so far. It keeps one
 * pending hash a level: the root of a complete subtree of 2^level leaves, so a log of millions
 * of entries folds without its leaves being held.
 *
 * Returns:
 *   `add(leaf)`, which takes the next leaf hash as 64 lowercase hex characters and throws a
 *   RangeError on anything else; `size()`, the leaves added; and `root()`, the root of those
 *   leaves (SHA-256 of no bytes for none), which leaves later `add`s undisturbed.
 */
export function rootFolder(): { add(leaf: string): void; size(): number; root(): string } {
  const pending: (string | undefined)[] = [];
  let count = 0;
  const add = (leaf: string): void => {
    if (typeof leaf !== "string" || !HEX_64.test(leaf)) {
      throw new RangeError(`leaf hash is not 64 lowercase hex characters: ${JSON.stringify(leaf)}`);
    }
    let carry = leaf;
    let level = 0;
    let left = pending[level];
    while (left !== undefined) {
      carry = nodeHash(left, carry);
      pending[level] = undefined;
      level += 1;
      left = pending[level];
    }
    pending[level] = carry;
    count += 1;
  };
  const root = (): string => {
    let acc: string | undefined;
    for (const hash of pending) {
      if (hash !== undefined) acc = acc === undefined ? hash : nodeHash(hash, acc);
    }
    return acc ?? EMPTY_ROOT;
  };
  return { add, size: () => count, root };
}
