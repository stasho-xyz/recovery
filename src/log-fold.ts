import { type Behind, LISTED } from "./log-check-warnings.js";
import { type Run, type Stop, get, messageOf } from "./log-fetch.js";
import { MAX_NEW_KEY_RECORDS, type NewKeyRecord } from "./log-head.js";
import { type LogEntry, parseLogEntry } from "./log-entry.js";
import { leafHash } from "./log-proof.js";
import { BUNDLE_WIDTH, decodeBundle, entriesPath, rootFolder } from "./log-tiles.js";
import type { OwnerExportFile } from "./owner-export.js";

/**
 * Steps 1 to 3 of the log check (spec 2026-12-19-owner-export-log-check § 4.1 and § 4.1a): the
 * log's entry bundles fetched a few at a time and folded in order into the root at the file's
 * size and at the log's, and what the entries hold that the check needs. Of an entry that is not
 * the owner's, a key record or genesis, only its leaf hash is used.
 */

/** A bundle of 256 entries of at most 65,535 bytes, each behind its 2-byte length. */
const MAX_BUNDLE_BYTES = BUNDLE_WIDTH * 65_537;
const IN_FLIGHT = 4;

/**
 * The owner, lower case; the bytes of each line of the file that carries an entry; and the
 * file's checkpoint size, below which the file must hold the entries the check reads.
 */
export type Wanted = {
  owner: string;
  held: ReadonlyMap<number, readonly Uint8Array[]>;
  below: number;
};

/** What the entries read so far hold that the check needs. */
export type Found = {
  /** Below the file's size: the first `LISTED` positions the file lacks, and how many in all. */
  listed: number[];
  missing: number;
  /** The hashes the owner's erase-by-hash entries name. */
  erased: Set<string>;
  /** The position of the owner's last entry below the file's size. */
  last: number | null;
  /** The owner's entries at or above the file's size. */
  behind: Behind;
  /** The key records at or above the file's size, one past the cap at most. */
  keyRecords: NewKeyRecord[];
};

type BundleRead = { kind: "read"; leaves: string[]; found: Found } | Stop;
/** The fold's roots, by tree size, at each size it was asked for; and what the entries hold. */
export type Folded = { kind: "folded"; roots: Map<number, string>; found: Found } | Stop;

function emptyFound(): Found {
  const behind = { listed: [], count: 0, at: null };
  return { listed: [], missing: 0, erased: new Set(), last: null, behind, keyRecords: [] };
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && Buffer.compare(a, b) === 0;
}

function isKeyRecord(entry: LogEntry): boolean {
  return entry.kind === "msg" && entry.class === "log-key";
}

function addListed(listed: number[], pos: number): void {
  if (listed.length < LISTED) listed.push(pos);
}

/** An entry at or above the file's size: the owner's is one the file is behind on. */
function noteAbove(entry: LogEntry, bytes: Uint8Array, mine: boolean, found: Found): void {
  if (entry.kind === "msg" && entry.class === "log-key") {
    if (found.keyRecords.length <= MAX_NEW_KEY_RECORDS) {
      found.keyRecords.push({ pos: entry.pos, bytes, entry });
    }
  }
  if (!mine) return;
  addListed(found.behind.listed, entry.pos);
  found.behind.count += 1;
  found.behind.at = entry.at;
}

/** Notes an entry the check reads (the owner's, a key record, genesis) in `found`. */
function note(entry: LogEntry, bytes: Uint8Array, wanted: Wanted, found: Found): void {
  const mine = entry.kind !== "genesis" && entry.owner.toLowerCase() === wanted.owner;
  if (mine && entry.kind === "erase" && entry.hash !== undefined) found.erased.add(entry.hash);
  if (entry.pos >= wanted.below) return noteAbove(entry, bytes, mine, found);
  if (!mine && entry.kind !== "genesis" && !isKeyRecord(entry)) return;
  const held = wanted.held.get(entry.pos) ?? [];
  if (!held.some((line) => sameBytes(line, bytes))) {
    addListed(found.listed, entry.pos);
    found.missing += 1;
  }
  if (mine) found.last = entry.pos;
}

/** Each entry's leaf hash in a bundle from position `first`, and what it holds of the owner's. */
function scan(entries: readonly Uint8Array[], first: number, wanted: Wanted): BundleRead {
  const leaves: string[] = [];
  const found = emptyFound();
  for (const [i, bytes] of entries.entries()) {
    const pos = first + i;
    leaves.push(leafHash(bytes));
    let entry: LogEntry;
    try {
      entry = parseLogEntry(bytes, pos);
    } catch (error) {
      return { kind: "unusable", reason: `entry ${pos} cannot be read: ${messageOf(error)}` };
    }
    note(entry, bytes, wanted, found);
  }
  return { kind: "read", leaves, found };
}

/** Bundle `index` of `width` entries: fetched, decoded, held to its width, and scanned. */
async function readBundle(
  run: Run,
  wanted: Wanted,
  index: number,
  width: number,
): Promise<BundleRead> {
  const path = entriesPath(index, width);
  const fetched = await get(run, path, MAX_BUNDLE_BYTES);
  if ("kind" in fetched) return fetched;
  let entries: Uint8Array[];
  try {
    entries = decodeBundle(fetched.bytes);
  } catch (error) {
    return { kind: "unusable", reason: `${path} is not an entry bundle: ${messageOf(error)}` };
  }
  if (entries.length !== width) {
    const reason = `${path} holds ${entries.length} entries where the checkpoint needs ${width}`;
    return { kind: "mismatch", reason };
  }
  return scan(entries, index * BUNDLE_WIDTH, wanted);
}

function addFound(into: Found, from: Found): void {
  for (const pos of from.listed) addListed(into.listed, pos);
  into.missing += from.missing;
  for (const hash of from.erased) into.erased.add(hash);
  if (from.last !== null) into.last = from.last;
  for (const pos of from.behind.listed) addListed(into.behind.listed, pos);
  into.behind.count += from.behind.count;
  if (from.behind.at !== null) into.behind.at = from.behind.at;
  for (const record of from.keyRecords) {
    if (into.keyRecords.length <= MAX_NEW_KEY_RECORDS) into.keyRecords.push(record);
  }
}

/**
 * The bundles of positions 0 to `size` - 1, fetched `IN_FLIGHT` at a time and folded in order:
 * the root at each of `sizes` (0 to `size`), and what they hold, or why the fold stopped.
 */
export async function foldLog(
  run: Run,
  wanted: Wanted,
  size: number,
  sizes: readonly number[],
): Promise<Folded> {
  const count = Math.ceil(size / BUNDLE_WIDTH);
  const folder = rootFolder();
  const found = emptyFound();
  const ahead: Promise<BundleRead>[] = [];
  const asked = new Set(sizes);
  const roots = new Map<number, string>();
  if (asked.has(0)) roots.set(0, folder.root());
  let next = 0;
  const fill = () => {
    while (next < count && ahead.length < IN_FLIGHT) {
      const width = Math.min(BUNDLE_WIDTH, size - next * BUNDLE_WIDTH);
      ahead.push(readBundle(run, wanted, next, width));
      next += 1;
    }
  };
  fill();
  for (let pending = ahead.shift(); pending !== undefined; pending = ahead.shift()) {
    const read = await pending;
    if (read.kind !== "read") return read;
    for (const leaf of read.leaves) {
      folder.add(leaf);
      if (asked.has(folder.size())) roots.set(folder.size(), folder.root());
    }
    addFound(found, read.found);
    fill();
  }
  return { kind: "folded", roots, found };
}

export function heldLines(file: OwnerExportFile): Map<number, Uint8Array[]> {
  const held = new Map<number, Uint8Array[]>();
  const lines = [...file.keys, ...file.entries, ...(file.genesis === null ? [] : [file.genesis])];
  for (const { pos, bytes } of lines) held.set(pos, [...(held.get(pos) ?? []), bytes]);
  return held;
}
