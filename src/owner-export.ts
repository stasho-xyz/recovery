import { type Hash, createHash } from "node:crypto";
import { createReadStream } from "node:fs";
import { open, stat } from "node:fs/promises";
import { ExportReadError } from "./export-source.js";
import {
  type EntryEnvelope,
  type EraseEntry,
  type GenesisEntry,
  type LogEntry,
  type MsgEntry,
  parseLogEntry,
} from "./log-entry.js";
import type { RecoveryWarning } from "./types.js";

/**
 * The reader of an owner's export (spec 2026-12-16-owner-export § 4): its lines, each held to its
 * kind's shape, and check 1 of § 6, the `end` line. A fault of a line is reported; the line is
 * left out only when nothing of a record can be read from it. Memory follows what is kept, not
 * what is read: the file is read line by line, and a line left out keeps only its reason.
 */

export const OWNER_EXPORT_FORMAT = "stasho-owner-export/1";
/**
 * The largest file read. The honest worst case (spec § 3: about 950 records) is every body at
 * the log's 200,000-byte cap, escaped as a JSON string (about 1.1 times), beside a project's
 * largest envelope in base64 (about 31 KB) and its entry and path (about 3 KB): about 241 MB.
 * Measured: reading a file holds up to about 1.3 times its size on the heap, and checking one
 * whose records are answered about twice its size (241 MB of 200 KB records: +482 MB). A file
 * over 200 MB therefore needs a machine with about 4 GB of memory; Node gives a 2 GB machine a
 * heap of about 512 MB.
 */
export const MAX_EXPORT_BYTES = 256 * 1024 * 1024;
/** The longest line read: a body's 200,000 bytes escaped, and its attachments, with room. */
export const MAX_LINE_BYTES = 16 * 1024 * 1024;
/**
 * The most attachments one line keeps. A body names an attachment as `"attachment":"<64 hex>"`,
 * at least 80 bytes with its separators, and a body is at most 200,000 bytes (the log's
 * `MAX_BODY_BYTES`): 2,500 names at most. The log sets no count of its own.
 */
export const MAX_ATTACHMENTS_PER_LINE = 2_500;
/** The most faults of lines listed one by one; the rest are counted in one warning. */
export const MAX_LISTED_PROBLEMS = 1000;

/** The header line, less its `kind` and `format`; a field that does not read is null. */
export type Header = {
  owner: string | null;
  madeAt: string | null;
  checkpoint: string | null;
  pending: number | null;
};
/** A line that carries an entry of the log: its line number, the entry and its proof. */
export type ProvenLine<E extends LogEntry = LogEntry> = {
  line: number;
  /** The entry's own position, as its stored bytes give it. */
  pos: number;
  /** The entry's stored bytes, as the file gives them. */
  bytes: Uint8Array;
  entry: E;
  /** The inclusion path, as the file gives it (hex, checked by `verifyInclusion`). */
  path: string[];
};
export type KeyLine = ProvenLine<MsgEntry> & { body: string };
/** The four signed fields of a record from before genesis, and the signature over them. */
export type SignedEnvelope = Omit<EntryEnvelope, "scheme">;
export type ExportLine = { line: number; class: string; envelope: SignedEnvelope; body: string };
export type Attachment = { hash: string; bytes: Uint8Array };
export type EntryLine = ProvenLine<MsgEntry | EraseEntry> & {
  /** Null for an `erase` entry and for a `msg` entry whose line carries no body. */
  body: string | null;
  attachments: Attachment[];
  erased: "attachment" | "all" | null;
};
export type OwnerExportFile = {
  header: Header;
  /** Null when no genesis line can be read; the fault is in `problems`. */
  genesis: ProvenLine<GenesisEntry> | null;
  keys: KeyLine[];
  exports: ExportLine[];
  entries: EntryLine[];
  /** The faults of the file and its lines, in line order, then the end line's. */
  problems: RecoveryWarning[];
};

/** A fault that leaves the line out; the text names why. */
class LineError extends Error {}

function bad(reason: string): never {
  throw new LineError(reason);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isCount(value: unknown): value is number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

/** Each field of `record` not in `allowed`, as a fault. */
function extraFields(record: Record<string, unknown>, allowed: readonly string[], f: string[]) {
  for (const key of Object.keys(record)) {
    if (!allowed.includes(key)) f.push(`unknown field ${JSON.stringify(key)}`);
  }
}

function text(value: unknown, name: string): string {
  if (typeof value !== "string") bad(`${name} is not a string`);
  return value;
}

/** Base64 bytes; a form other than canonical padded base64 is a fault, its bytes still read. */
function base64(value: unknown, name: string, f: string[]): Uint8Array {
  const encoded = text(value, name);
  const bytes = Buffer.from(encoded, "base64");
  if (bytes.toString("base64") !== encoded) f.push(`${name} is not canonical padded base64`);
  return new Uint8Array(bytes);
}

const HASH = /^[0-9a-f]{64}$/;
/** The most steps of an inclusion path `verifyInclusion` reads (a safe-integer tree's depth). */
const MAX_PATH_STEPS = 64;

/** The inclusion path; anything but at most 64 hashes is a fault, and no path is kept. */
function pathOf(value: unknown, f: string[]): string[] {
  const isHash = (step: unknown) => typeof step === "string" && HASH.test(step);
  if (Array.isArray(value) && value.length <= MAX_PATH_STEPS && value.every(isHash)) {
    return [...(value as string[])];
  }
  f.push(`path is not a list of at most ${MAX_PATH_STEPS} hashes`);
  return [];
}

/** The entry `bytes` store, read at the position they give for themselves. */
function entryOf(bytes: Uint8Array): LogEntry {
  let claimed: unknown;
  try {
    claimed = (JSON.parse(Buffer.from(bytes).toString("utf8")) as { pos?: unknown }).pos;
  } catch {
    bad("entry is not JSON");
  }
  if (!isCount(claimed)) bad("entry has no position");
  try {
    return parseLogEntry(bytes, claimed);
  } catch (error) {
    bad((error as Error).message);
  }
}

const PROVEN = ["kind", "pos", "entry", "path"];

function provenOf(record: Record<string, unknown>, line: number, f: string[]): ProvenLine {
  const bytes = base64(record["entry"], "entry", f);
  const entry = entryOf(bytes);
  if (record["pos"] !== entry.pos) f.push(`the line's pos is not its entry's ${entry.pos}`);
  return { line, pos: entry.pos, bytes, entry, path: pathOf(record["path"], f) };
}

function genesisLine(record: Record<string, unknown>, line: number, f: string[]) {
  extraFields(record, PROVEN, f);
  const proven = provenOf(record, line, f);
  if (proven.entry.kind !== "genesis") bad("the genesis line holds no genesis entry");
  return proven as ProvenLine<GenesisEntry>;
}

function keyLine(record: Record<string, unknown>, line: number, f: string[]): KeyLine {
  extraFields(record, [...PROVEN, "body"], f);
  const proven = provenOf(record, line, f);
  const { entry } = proven;
  if (entry.kind !== "msg" || entry.class !== "log-key") bad("a key line holds no key record");
  return { ...(proven as ProvenLine<MsgEntry>), body: text(record["body"], "body") };
}

const ENVELOPE_KEYS = ["chain", "sender", "type", "item_hash", "signature"];

function exportLine(record: Record<string, unknown>, line: number, f: string[]): ExportLine {
  extraFields(record, ["kind", "class", "envelope", "body"], f);
  const envelope = record["envelope"];
  if (!isRecord(envelope)) bad("envelope is not an object");
  extraFields(envelope, ENVELOPE_KEYS, f);
  const signed: Record<string, string> = {};
  for (const key of ENVELOPE_KEYS) signed[key] = text(envelope[key], `envelope.${key}`);
  const cls = text(record["class"], "class");
  const body = text(record["body"], "body");
  return { line, class: cls, envelope: signed as SignedEnvelope, body };
}

/** The classes but `project` whose content names an attachment at its top level. */
const ATTACHED_CLASSES = ["deployment", "deployment-amend", "terms", "case", "trial", "vm"];

function own(record: Record<string, unknown>, key: string): unknown {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

/** The content a body of `cls` names its attachments in: version 2's or today's, or null. */
function contentOf(cls: string, parsed: Record<string, unknown>): unknown {
  const content = own(parsed, "content");
  const isV2 = Object.keys(parsed)[0] === "format";
  if (!isV2 || cls !== "project") return content;
  return isRecord(content) ? own(content, "projects") : undefined;
}

/** What may name an attachment: each project of a project record, or the content itself. */
function holdersOf(cls: string, content: unknown): unknown[] {
  if (!isRecord(content)) return [];
  if (cls === "project") return Object.values(content);
  return ATTACHED_CLASSES.includes(cls) ? [content] : [];
}

/**
 * The attachment hashes the content of a body of `cls` names, as `@stasho/records-log`'s
 * `attachmentsOf` reads them: each project's `attachment` in a project record, the content's own
 * in the classes with a private half, in body order and each once. The one rule of the tool: the
 * reader applies it to a body's text (`attachmentsNamedBy`), the checks to a bound record's
 * content.
 */
export function attachmentsIn(cls: string, content: unknown): string[] {
  const hashes: string[] = [];
  for (const holder of holdersOf(cls, content)) {
    const hash = isRecord(holder) ? own(holder, "attachment") : undefined;
    if (typeof hash === "string" && HASH.test(hash) && !hashes.includes(hash)) hashes.push(hash);
  }
  return hashes;
}

/**
 * The attachment hashes a body of `cls` names (`attachmentsIn` over its content, version 2's or
 * today's); none for a body that does not parse. The backend's `recovery-owner-export.test.ts`
 * holds it equal to the package's.
 */
export function attachmentsNamedBy(cls: string, body: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return [];
  }
  return attachmentsIn(cls, isRecord(parsed) ? contentOf(cls, parsed) : undefined);
}

/**
 * The attachments of a line that its body names (`attachmentsNamedBy`), once each, at most
 * `MAX_ATTACHMENTS_PER_LINE`. Any other item is a fault and is not kept; each kind of fault is
 * reported once per line.
 */
function attachmentsOf(value: unknown, named: ReadonlySet<string>, f: string[]): Attachment[] {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length === 0) {
    f.push("attachments is not a non-empty list");
    return [];
  }
  const held = new Map<string, Uint8Array>();
  const faults: string[] = [];
  for (const item of value as unknown[]) {
    const fault = attachmentFault(item, named, held);
    if (fault !== null) {
      faults.push(fault);
      continue;
    }
    const { hash, bytes } = item as AttachmentItem;
    held.set(hash, base64(bytes, "attachment bytes", faults));
  }
  f.push(...new Set(faults));
  return [...held].map(([hash, bytes]) => ({ hash, bytes }));
}

type AttachmentItem = { hash: string; bytes: string };

function isAttachmentItem(item: unknown): item is AttachmentItem {
  if (!isRecord(item) || Object.keys(item).length !== 2) return false;
  return typeof item["hash"] === "string" && typeof item["bytes"] === "string";
}

/** Why `item` cannot be an attachment of the body, given those `held` already; else null. */
function attachmentFault(
  item: unknown,
  named: ReadonlySet<string>,
  held: ReadonlyMap<string, Uint8Array>,
): string | null {
  if (!isAttachmentItem(item)) return "an attachment is not a hash and its bytes, alone";
  if (!HASH.test(item["hash"])) return "an attachment's hash is not 64 lowercase hex characters";
  if (!named.has(item["hash"])) return "an attachment the body does not name";
  if (held.has(item["hash"])) return "an attachment listed twice";
  if (held.size >= MAX_ATTACHMENTS_PER_LINE) {
    return `more than ${MAX_ATTACHMENTS_PER_LINE} attachments, more than a body can name`;
  }
  return null;
}

function erasedOf(value: unknown, f: string[]): EntryLine["erased"] {
  if (value === undefined) return null;
  if (value === "attachment" || value === "all") return value;
  f.push("erased is not a part");
  return null;
}

/** What a `msg` entry's line carries beside its proof; a mark its bytes contradict is dropped. */
function namedSet(cls: string, body: string | null): Set<string> {
  return new Set(body === null ? [] : attachmentsNamedBy(cls, body));
}

function msgParts(record: Record<string, unknown>, cls: string, f: string[]) {
  let erased = erasedOf(record["erased"], f);
  const given = record["body"];
  if (given !== undefined && typeof given !== "string") f.push("body is not a string");
  const body = typeof given === "string" ? given : null;
  let attachments = attachmentsOf(record["attachments"], namedSet(cls, body), f);
  if (body !== null && erased === "all") {
    f.push("a body on an entry marked erased whole: the mark is not read");
    erased = null;
  }
  if (erased !== null && attachments.length > 0) {
    f.push("attachments on an entry marked erased: they are not read");
    attachments = [];
  }
  return { body, attachments, erased };
}

function entryLine(record: Record<string, unknown>, line: number, f: string[]): EntryLine {
  extraFields(record, [...PROVEN, "body", "attachments", "erased"], f);
  const read = provenOf(record, line, f);
  if (read.entry.kind === "genesis") bad("an entry line holds genesis");
  const proven = read as ProvenLine<MsgEntry | EraseEntry>;
  const { entry } = proven;
  if (entry.kind === "msg") return { ...proven, ...msgParts(record, entry.class, f) };
  if (Object.keys(record).length !== PROVEN.length) f.push("an erase entry's line carries more");
  return { ...proven, body: null, attachments: [], erased: null };
}

// The file, line by line.

type Kind = "genesis" | "key" | "export" | "entry";
const RANKS: Readonly<Record<Kind, number>> = { genesis: 1, key: 2, export: 3, entry: 4 };
/** The failure code of a fault of each kind of line. */
const CODES: Readonly<Record<Kind, string>> = {
  genesis: "LOG_KEYS_UNTRUSTED",
  key: "LOG_KEYS_UNTRUSTED",
  export: "EXPORT_LINE_REJECTED",
  entry: "EXPORT_LINE_REJECTED",
};

type Reading = Omit<OwnerExportFile, "header"> & {
  rank: number;
  last: Record<string, number>;
  seen: Record<string, Set<number | string>>;
  counts: Record<string, number>;
  /** Every code a fault was reported under. */
  codes: Set<string>;
  /** Faults past `MAX_LISTED_PROBLEMS`, counted by code and not listed. */
  unlisted: Map<string, number>;
};

/** Lists a fault; past the cap only the first of each code is listed, the rest are counted. */
function report(reading: Reading, code: string, detail: string): void {
  const { problems, codes, unlisted } = reading;
  if (problems.length < MAX_LISTED_PROBLEMS || !codes.has(code)) problems.push({ code, detail });
  else unlisted.set(code, (unlisted.get(code) ?? 0) + 1);
  codes.add(code);
}

/** `key` once per kind of line: a repeat leaves the line out. */
function once(reading: Reading, kind: Kind, key: number | string, what: string): void {
  const seen = (reading.seen[kind] ??= new Set());
  if (seen.has(key)) bad(`repeats ${what}`);
  seen.add(key);
}

/** A key or entry line above the last of its kind; one out of order is a fault, still read. */
function placed<T extends ProvenLine>(reading: Reading, kind: Kind, proven: T, f: string[]): T {
  once(reading, kind, proven.pos, `position ${proven.pos}`);
  if (proven.pos < (reading.last[kind] ?? -1)) f.push(`${kind} lines are not in position order`);
  reading.last[kind] = Math.max(proven.pos, reading.last[kind] ?? -1);
  return proven;
}

type Filing = (
  reading: Reading,
  record: Record<string, unknown>,
  line: number,
  f: string[],
) => void;

/** How each kind of line between the header and the `end` line is filed. */
const FILINGS: Readonly<Record<Kind, Filing>> = {
  genesis: (reading, record, line, f) => {
    if (reading.genesis !== null) bad("a second genesis line");
    reading.genesis = genesisLine(record, line, f);
  },
  key: (reading, record, line, f) => {
    reading.keys.push(placed(reading, "key", keyLine(record, line, f), f));
  },
  export: (reading, record, line, f) => {
    const read = exportLine(record, line, f);
    once(reading, "export", read.envelope.item_hash, `record ${read.envelope.item_hash}`);
    reading.exports.push(read);
  },
  entry: (reading, record, line, f) => {
    reading.entries.push(placed(reading, "entry", entryLine(record, line, f), f));
  },
};

function jsonOf(bytes: Uint8Array): unknown {
  try {
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    bad("not valid UTF-8 JSON");
  }
}

function kindOf(value: unknown): Kind | null {
  const kind = isRecord(value) ? value["kind"] : undefined;
  return typeof kind === "string" && Object.hasOwn(RANKS, kind) ? (kind as Kind) : null;
}

/** Files one line between the header and the end, reporting its faults under its kind's code. */
function readLine(reading: Reading, bytes: Uint8Array, line: number): void {
  let value: unknown;
  try {
    value = jsonOf(bytes);
  } catch (error) {
    if (!(error instanceof LineError)) throw error;
    return report(reading, "EXPORT_LINE_REJECTED", `line ${line}: ${error.message}`);
  }
  const kind = kindOf(value);
  if (kind === null) return report(reading, "EXPORT_LINE_REJECTED", `line ${line}: no known kind`);
  fileLine(reading, kind, value as Record<string, unknown>, line);
}

/** Files a line of `kind`, after the lines before it. */
function fileLine(reading: Reading, kind: Kind, value: Record<string, unknown>, line: number) {
  reading.counts[kind] = (reading.counts[kind] ?? 0) + 1;
  const faults: string[] = [];
  if (RANKS[kind] < reading.rank) faults.push("out of the file's order of kinds");
  reading.rank = Math.max(reading.rank, RANKS[kind]);
  try {
    FILINGS[kind](reading, value, line, faults);
  } catch (error) {
    if (!(error instanceof LineError)) throw error;
    faults.push(`${error.message}; the line is left out`);
  }
  for (const fault of faults) report(reading, CODES[kind], `line ${line}: ${fault}`);
}

// The header.

function isHeader(value: unknown): value is Record<string, unknown> {
  return isRecord(value) && value["kind"] === "header" && value["format"] === OWNER_EXPORT_FORMAT;
}

const HEADER_FIELDS = ["kind", "format", "owner", "madeAt", "checkpoint", "pending"];

/** The header's owner in lower case, or null; a form the writer does not write is a fault. */
function ownerOf(value: unknown, fault: (detail: string) => void): string | null {
  if (typeof value === "string" && /^0x[0-9a-f]{40}$/.test(value)) return value;
  if (typeof value === "string" && /^0x[0-9a-fA-F]{40}$/.test(value)) {
    fault("owner is not in lower case");
    return value.toLowerCase();
  }
  fault("owner is not a 0x address");
  return null;
}

/**
 * The header the first line holds; every field that does not read is reported under its code.
 *
 * Throws:
 *   ExportReadError when the first line is not the header of an owner's export.
 */
function headerOf(bytes: Uint8Array, reading: Reading): Header {
  let value: unknown;
  try {
    value = jsonOf(bytes);
  } catch {
    value = null;
  }
  if (!isHeader(value)) {
    throw new ExportReadError(
      `not an owner's export: its first line is no ${OWNER_EXPORT_FORMAT} header`,
    );
  }
  const fault = (code: string) => (detail: string) => report(reading, code, `line 1: ${detail}`);
  const f: string[] = [];
  extraFields(value, HEADER_FIELDS, f);
  for (const detail of f) fault("EXPORT_LINE_REJECTED")(detail);
  const read = (name: string, code: string) => {
    const field = value[name];
    if (typeof field === "string") return field;
    fault(code)(`${name} is not a string`);
    return null;
  };
  const pending = isCount(value["pending"]) ? value["pending"] : null;
  if (pending === null) fault("EXPORT_PENDING")("pending is not a whole number of entries");
  return {
    owner: ownerOf(value["owner"], fault("EXPORT_LINE_REJECTED")),
    madeAt: read("madeAt", "EXPORT_LINE_REJECTED"),
    checkpoint: read("checkpoint", "CHECKPOINT_INVALID"),
    pending,
  };
}

// The end line (check 1).

function truncated(detail: string): RecoveryWarning {
  return { code: "EXPORT_TRUNCATED", detail: `the export is not whole: ${detail}` };
}

/** The `end` line `bytes` hold, in its shape, or null. */
function endOf(bytes: Uint8Array, ended: boolean): Record<string, unknown> | null {
  if (!ended) return null;
  try {
    const end = jsonOf(bytes);
    if (!isRecord(end) || end["kind"] !== "end") return null;
    return Object.keys(end).length === 3 ? end : null;
  } catch (error) {
    if (!(error instanceof LineError)) throw error;
    return null;
  }
}

function countsFit(stated: unknown, counts: Record<string, number>): boolean {
  if (!isRecord(stated) || Object.keys(stated).length !== 3) return false;
  return ["key", "export", "entry"].every((kind) => stated[kind] === (counts[kind] ?? 0));
}

function checkEnd(end: Record<string, unknown>, hash: string, counts: Record<string, number>) {
  if (end["sha256"] !== hash) return truncated("the end line's SHA-256 is not that of the file");
  if (!countsFit(end["counts"], counts)) {
    return truncated("the end line's counts are not those of the file");
  }
  return null;
}

/** A line read but not yet filed: the last line is the `end` line, or the file is cut. */
type Held = { bytes: Uint8Array; ended: boolean; line: number; before: Hash };

/**
 * Reads an owner's export one line at a time: `push` each line's bytes (without its newline,
 * `ended` when one followed), then `finish`. The bytes of a line are not kept once it is read.
 */
function exportReader() {
  const reading: Reading = {
    genesis: null,
    keys: [],
    exports: [],
    entries: [],
    problems: [],
    rank: 1,
    last: {},
    seen: {},
    counts: {},
    codes: new Set(),
    unlisted: new Map(),
  };
  const hash = createHash("sha256");
  let header: Header | null = null;
  let held: Held | null = null;
  let lines = 0;
  const NEWLINE = Uint8Array.of(0x0a);
  const fileHeld = (h: Held): void => {
    if (h.ended) readLine(reading, h.bytes, h.line);
    else report(reading, "EXPORT_LINE_REJECTED", `line ${h.line}: cut short, no newline`);
  };
  return {
    push(bytes: Uint8Array, ended: boolean): void {
      lines += 1;
      if (header === null) header = headerOf(bytes, reading);
      else {
        if (held !== null) fileHeld(held);
        held = { bytes, ended, line: lines, before: hash.copy() };
      }
      hash.update(bytes);
      if (ended) hash.update(NEWLINE);
    },
    finish(): OwnerExportFile {
      if (header === null) throw new ExportReadError("not an owner's export: the file is empty");
      const last: Held | null = held;
      const end = last === null ? null : endOf(last.bytes, last.ended);
      if (last !== null && end === null) fileHeld(last);
      const fault =
        last === null || end === null
          ? truncated("its last line is not an end line")
          : checkEnd(end, last.before.digest("hex"), reading.counts);
      return fileOf(header, reading, fault);
    },
  };
}

function fileOf(header: Header, reading: Reading, end: RecoveryWarning | null): OwnerExportFile {
  const { genesis, keys, exports, entries, problems } = reading;
  if (reading.unlisted.size > 0) {
    const counts = [...reading.unlisted];
    const total = counts.reduce((sum, [, n]) => sum + n, 0);
    const named = counts.map(([code, n]) => `${code} ${n}`).join(", ");
    const detail = `${total} more faults of lines are not listed (${named})`;
    problems.push({ code: "EXPORT_FAULTS_UNLISTED", detail });
  }
  if (genesis === null) {
    problems.push({ code: "LOG_KEYS_UNTRUSTED", detail: "no genesis line can be read" });
  }
  if (end !== null) problems.push(end);
  return { header, genesis, keys, exports, entries, problems };
}

function tooLong(line: number): ExportReadError {
  return new ExportReadError(
    `line ${line} is over ${MAX_LINE_BYTES} bytes, longer than any line of an honest export`,
  );
}

function tooLarge(size: number): ExportReadError {
  return new ExportReadError(
    `the file is ${size} bytes, over the ${MAX_EXPORT_BYTES} bytes of the largest export read`,
  );
}

/**
 * Reads an owner's export from its bytes: every line held to its kind's shape and order, each
 * entry by the log's own codec, and the `end` line checked (spec § 6, check 1).
 *
 * Returns:
 *   The lines read. `problems` holds each fault: `EXPORT_LINE_REJECTED` for a line of a record,
 *   `LOG_KEYS_UNTRUSTED` for the genesis and key lines, `CHECKPOINT_INVALID` and
 *   `EXPORT_PENDING` for those header fields, and `EXPORT_TRUNCATED` for the `end` line.
 *
 * Throws:
 *   ExportReadError when the first line is not the header of an owner's export, or the file or
 *   a line is over `MAX_EXPORT_BYTES` or `MAX_LINE_BYTES`.
 */
export function parseOwnerExport(bytes: Uint8Array): OwnerExportFile {
  if (bytes.length > MAX_EXPORT_BYTES) throw tooLarge(bytes.length);
  const reader = exportReader();
  let start = 0;
  let line = 0;
  while (start < bytes.length) {
    const at = bytes.indexOf(0x0a, start);
    const end = at === -1 ? bytes.length : at;
    line += 1;
    if (end - start > MAX_LINE_BYTES) throw tooLong(line);
    reader.push(bytes.subarray(start, end), at !== -1);
    start = end + 1;
  }
  return reader.finish();
}

/**
 * The lines of a byte stream, each without its newline and `ended` when one followed it.
 *
 * Throws:
 *   ExportReadError when a line is over `MAX_LINE_BYTES`.
 */
export async function* streamLines(chunks: AsyncIterable<Buffer>) {
  let parts: Buffer[] = [];
  let length = 0;
  let line = 1;
  for await (const chunk of chunks) {
    let start = 0;
    for (let at = chunk.indexOf(0x0a); at !== -1; at = chunk.indexOf(0x0a, start)) {
      if (length + at - start > MAX_LINE_BYTES) throw tooLong(line);
      yield { bytes: Buffer.concat([...parts, chunk.subarray(start, at)]), ended: true };
      parts = [];
      length = 0;
      start = at + 1;
      line += 1;
    }
    length += chunk.length - start;
    if (length > MAX_LINE_BYTES) throw tooLong(line);
    if (start < chunk.length) parts.push(chunk.subarray(start));
  }
  if (length > 0) yield { bytes: Buffer.concat(parts), ended: false };
}

/**
 * Reads the owner's export at `path` as a stream, line by line (`parseOwnerExport`'s checks).
 *
 * Throws:
 *   ExportReadError when the file cannot be read, and as `parseOwnerExport` throws.
 */
export async function readOwnerExport(path: string): Promise<OwnerExportFile> {
  const reader = exportReader();
  try {
    const { size } = await stat(path);
    if (size > MAX_EXPORT_BYTES) throw tooLarge(size);
    for await (const { bytes, ended } of streamLines(createReadStream(path))) {
      reader.push(bytes, ended);
    }
  } catch (error) {
    if (error instanceof ExportReadError) throw error;
    throw new ExportReadError(`cannot read ${path}: ${(error as Error).message}`);
  }
  return reader.finish();
}

/** The most bytes of a first line read to tell the two kinds of export apart. */
const FIRST_LINE_BYTES = 128 * 1024;

/**
 * Whether `path` is a file whose first line is the header of an owner's export, which tells it
 * from today's nightly export. False for a directory and for any other first line.
 *
 * Throws:
 *   ExportReadError when the path cannot be read.
 */
export async function isOwnerExport(path: string): Promise<boolean> {
  let head: Buffer;
  try {
    const handle = await open(path, "r");
    try {
      if (!(await handle.stat()).isFile()) return false;
      const buffer = Buffer.alloc(FIRST_LINE_BYTES);
      const { bytesRead } = await handle.read(buffer, 0, FIRST_LINE_BYTES, 0);
      head = buffer.subarray(0, bytesRead);
    } finally {
      await handle.close();
    }
  } catch (error) {
    throw new ExportReadError(`cannot read ${path}: ${(error as Error).message}`);
  }
  const newline = head.indexOf(0x0a);
  try {
    return isHeader(jsonOf(newline === -1 ? head : head.subarray(0, newline)));
  } catch {
    return false;
  }
}
