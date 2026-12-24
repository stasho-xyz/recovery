import { createHash } from "node:crypto";
import { ExportReadError } from "./export-source.js";
import type { LogCheck } from "./log-check.js";
import { REGISTRY_KEYS, type RegistryKey, leafHash, verifyInclusion } from "./log-proof.js";
import {
  type Chains,
  type Checkpoint,
  type KeyState,
  type Note,
  type Warn,
  byPosition,
  chainStep,
  checkSigners,
  genesisLeafOf,
  keyStateAt,
  logKeysOf,
  noteOf,
} from "./owner-export-keys.js";
import type { MsgEntry } from "./log-entry.js";
import {
  type EntryLine,
  type ExportLine,
  MAX_LISTED_PROBLEMS,
  type OwnerExportFile,
  type ProvenLine,
  attachmentsIn,
} from "./owner-export.js";
import { bindContent, signatureRecoversSender } from "./trust.js";
import type { AlephMessage, RecoveryWarning } from "./types.js";

/**
 * Checks 2 to 6 of an owner's export (spec 2026-12-16-owner-export § 6): the registry and log
 * keys, the checkpoint's signer, every entry's inclusion, the owner's chain, and every record's
 * hash, signature and attachments. A record whose own hash and signature hold is answered
 * whatever else failed; every failure is a warning.
 */

/** One record of the owner's whose body hashes to its name and whose signature holds. */
export type VerifiedRecord = {
  class: string;
  message: AlephMessage;
  /** Place in the file's order, used in place of `time`. */
  order: number;
  attachments: ReadonlyMap<string, Uint8Array>;
  /** `attachment` when an erasure took its attachments; a record erased whole is not one. */
  erased: "attachment" | null;
} & (
  | { source: "export" }
  | {
      source: "log";
      /** Its entry is in the tree of a checkpoint signed by a log key of a trusted chain. */
      proven: boolean;
    }
);

/**
 * A record an erasure took whole: an entry of the log an erase entry of the file took, or one
 * marked `erased: "all"`, or a record from before genesis erased by its hash (`pos`, `at`,
 * `sender` and `class` null). `ref` is always null: a log entry carries its class, its log time
 * and its envelope, never the body's `ref`, which the erasure took with the body.
 */
export type ErasedWhole = {
  pos: number | null;
  itemHash: string;
  class: string | null;
  ref: string | null;
  /** The entry's `at`: when the log took it, in Unix milliseconds. */
  at: number | null;
  sender: string | null;
};

/**
 * How recent the file is. When it holds an entry of the owner's (`source: "log"`): the owner's
 * last entry in it, of any kind, by position, with the log's own time of it (`at`, in Unix
 * milliseconds, part of the entry's stored bytes) and whether the entry is `proven` in the
 * checkpoint's tree. When it holds none (`source: "export"`): the time the log started (genesis's
 * `at`, as an ISO string), null when the genesis line is missing or not proven in a trusted
 * checkpoint's tree. No record's signed time is given: a record states it for itself, and it does
 * not say how far the file runs.
 */
export type Newest =
  | { source: "log"; pos: number; at: number; proven: boolean }
  | { source: "export"; logStartedAt: string | null };

/** What `verifyOwnerExport` answers. */
export type OwnerExportCheck = {
  records: VerifiedRecord[];
  warnings: RecoveryWarning[];
  checkpoint: Checkpoint | null;
  /** Where the file's key chain stands at its checkpoint's size: the log check goes on from it. */
  keys: KeyState;
  newest: Newest;
  erasedWhole: ErasedWhole[];
};

/** The channel every record a wallet owns is written on: the one the log admits them on. */
const CHANNEL = "STASHO_CHANNEL_V1";
/** The classes a wallet owns, by the aggregate key or post type each is written with. */
const AGGREGATE_CLASSES: ReadonlyMap<string, string> = new Map([
  ["security", "permissions"],
  ["projects", "project"],
]);
const POST_CLASSES: ReadonlyMap<string, string> = new Map([
  ["aleph-cloud-deployment", "deployment"],
  ["amend", "deployment-amend"],
  ["stasho-agent-key-event", "agent-key-event"],
  ["stasho-vm-record", "vm"],
  ["stasho-export-reminder", "export-reminder"],
]);
/** The classes that began after the log did: no record of one is from before genesis. */
const LOG_ONLY_CLASSES: ReadonlySet<string> = new Set(["export-reminder"]);

/** The message content `bindContent` reads from `body`, when `body` hashes to `itemHash`. */
type Bound = AlephMessage["content"];

/** Check 4: the line's entry is in the tree of the note; warned when it is not. */
function checkProof(line: ProvenLine, note: Note, warn: Warn): boolean {
  const leaf = leafHash(line.bytes);
  const at = { leaf, index: line.pos, size: note.size, root: note.root, path: line.path };
  if (verifyInclusion(at)) return true;
  warn("ENTRY_UNPROVEN", `line ${line.line}: entry ${line.pos} is not in the checkpoint's tree`);
  return false;
}

/**
 * Check 4 over every line that carries an entry. Answers the lines proven in the note's tree;
 * with no readable note, none, and one `ENTRY_UNPROVEN` says so.
 */
function checkProofs(file: OwnerExportFile, note: Note | null, warn: Warn): Set<ProvenLine> {
  const lines: ProvenLine[] = [...file.keys, ...file.entries];
  if (file.genesis !== null) lines.unshift(file.genesis);
  if (note === null) {
    warn(
      "ENTRY_UNPROVEN",
      `none of the file's ${lines.length} entries can be proven: no checkpoint`,
    );
    return new Set();
  }
  return new Set(lines.filter((line) => checkProof(line, note, warn)));
}

/** The class a bound body is written as, by its wire type and key or post type. */
function classOf(type: string, content: Bound): string | undefined {
  if (type === "AGGREGATE" && typeof content.key === "string") {
    return AGGREGATE_CLASSES.get(content.key);
  }
  if (type === "POST" && typeof content.type === "string") return POST_CLASSES.get(content.type);
  return undefined;
}

type Signed = { chain: string; sender: string; type: string; item_hash: string; signature: string };

/**
 * Check 6 for one record: its body hashes to its name, its signature recovers its sender, its
 * body is the owner's and of `cls`. Answers the bound content, or why the record is refused.
 */
function checkRecord(signed: Signed, body: string, owner: string, cls: string): Bound | string {
  if (signed.chain !== "ETH" || !["AGGREGATE", "POST"].includes(signed.type)) {
    return "not an ETH AGGREGATE or POST";
  }
  const bound = bindContent({ item_content: body, item_hash: signed.item_hash, type: signed.type });
  if ("reason" in bound) return bound.reason;
  if (!signatureRecoversSender(signed)) return "signature does not recover sender";
  const { content } = bound;
  if (typeof content.address !== "string" || content.address.toLowerCase() !== owner) {
    return "a record of another owner";
  }
  if (classOf(signed.type, content) !== cls) return `the body is not a ${cls} record`;
  return content;
}

function messageOf(signed: Signed, body: string, content: Bound): AlephMessage {
  const { chain, sender, signature, item_hash } = signed;
  const type = signed.type as AlephMessage["type"];
  return {
    type,
    channel: CHANNEL,
    chain,
    sender,
    signature,
    item_hash,
    item_content: body,
    content,
  };
}

/** The pre-genesis records the owner's proven erase entries in the file erased by hash. */
function erasedByHash(entries: readonly EntryLine[], proven: ReadonlySet<number>) {
  const erased = new Map<string, number>();
  for (const { entry, pos } of entries) {
    if (entry.kind !== "erase" || entry.hash === undefined || !proven.has(pos)) continue;
    erased.set(entry.hash, pos);
  }
  return erased;
}

/**
 * The position of the owner's log entry of each record, the first where a record repeats; each
 * repeat is warned: a record has one place in the log.
 */
function loggedHashes(mine: readonly EntryLine[], warn: Warn): Map<string, number> {
  const logged = new Map<string, number>();
  for (const { entry, line, pos } of mine) {
    if (entry.kind !== "msg") continue;
    const hash = entry.msg.item_hash;
    const first = logged.get(hash);
    if (first === undefined) logged.set(hash, pos);
    else warn("EXPORT_LINE_REJECTED", `line ${line}: entry ${pos} repeats entry ${first}`, hash);
  }
  return logged;
}

/** Where else the file places a record from before genesis: erased by its hash, or in the log. */
type Elsewhere = { erased: ReadonlyMap<string, number>; logged: ReadonlyMap<string, number> };

/** Why a record from before genesis is not read where the file also places it, or null. */
function placedElsewhere(hash: string, elsewhere: Elsewhere): string | null {
  const erasedAt = elsewhere.erased.get(hash);
  if (erasedAt !== undefined) {
    return `the record was erased by its hash in entry ${erasedAt}, yet the file holds it`;
  }
  const loggedAt = elsewhere.logged.get(hash);
  if (loggedAt === undefined) return null;
  return `the record is in the log at entry ${loggedAt}: its copy before genesis is not read`;
}

/** Check 6 for one record from before genesis: its bound content, or why it is refused. */
function checkExportLine(line: ExportLine, owner: string, elsewhere: Elsewhere): Bound | string {
  if (LOG_ONLY_CLASSES.has(line.class)) {
    return `no ${line.class} record is from before the log started`;
  }
  const placed = placedElsewhere(line.envelope.item_hash, elsewhere);
  return placed ?? checkRecord(line.envelope, line.body, owner, line.class);
}

/**
 * The records from before genesis, each checked (check 6). One erased by its hash, or also in
 * the log, is refused: a record has one place in the file's order, and the log's decides. So is
 * one of a class that began after the log did.
 */
function exportRecords(
  lines: readonly ExportLine[],
  owner: string,
  elsewhere: Elsewhere,
  warn: Warn,
): VerifiedRecord[] {
  const records: VerifiedRecord[] = [];
  for (const line of lines) {
    const hash = line.envelope.item_hash;
    const checked = checkExportLine(line, owner, elsewhere);
    if (typeof checked === "string") {
      warn("EXPORT_LINE_REJECTED", `line ${line.line}: ${checked}`, hash);
      continue;
    }
    const message = messageOf(line.envelope, line.body, checked);
    const base = { class: line.class, message, order: line.line, attachments: new Map() };
    records.push({ ...base, erased: null, source: "export" });
  }
  return records;
}

/** The attachments of a record that hash to the names its body gives; the rest are warned. */
function checkAttachments(line: EntryLine, named: readonly string[], warn: Warn) {
  const held = new Map<string, Uint8Array>();
  const where = `line ${line.line}: entry ${line.pos}`;
  for (const { hash, bytes } of line.attachments) {
    const sha256 = createHash("sha256").update(bytes).digest("hex");
    if (!named.includes(hash) || held.has(hash)) {
      warn("EXPORT_LINE_REJECTED", `${where}: attachment ${hash} is not named once`);
    } else if (sha256 !== hash) {
      warn("EXPORT_LINE_REJECTED", `${where}: attachment ${hash} does not hash to its name`);
    } else {
      held.set(hash, bytes);
    }
  }
  for (const hash of named.filter((name) => !held.has(name))) {
    warn("EXPORT_LINE_REJECTED", `${where}: attachment ${hash} is missing`);
  }
  return held;
}

/**
 * The parts the owner's erase entries take, by target position. Only an erase entry proven in
 * the checkpoint's tree counts: one that is not is `ENTRY_UNPROVEN` already, and takes nothing.
 */
function erasuresOf(lines: readonly EntryLine[], proven: ReadonlySet<number>) {
  const parts = new Map<number, Set<string>>();
  for (const { entry } of lines) {
    if (entry.kind !== "erase" || entry.target === undefined || !proven.has(entry.pos)) continue;
    parts.set(entry.target, (parts.get(entry.target) ?? new Set()).add(entry.part));
  }
  return parts;
}

/** `ERASURE_UNPROVEN` when the line's `erased` mark has no erase entry in the file behind it. */
function checkErased(line: EntryLine, proofs: Map<number, Set<string>>, warn: Warn): void {
  const parts = proofs.get(line.pos);
  const proven = line.erased === "all" ? parts?.has("all") : parts !== undefined;
  if (proven === true) return;
  const { item_hash } = (line.entry as MsgEntry).msg;
  warn(
    "ERASURE_UNPROVEN",
    `line ${line.line}: entry ${line.pos} is marked erased (${line.erased}) on Stasho's word: ` +
      "no erase entry in the file took it",
    item_hash,
  );
}

/** What the owner's entries hold: the records, those erased whole, and the proof of each. */
type Logged = {
  owner: string;
  proven: ReadonlySet<number>;
  proofs: Map<number, Set<string>>;
  records: VerifiedRecord[];
  erasedWhole: ErasedWhole[];
  warn: Warn;
};

/** A `msg` entry erased whole: listed, never answered; bytes still on its line are a fault. */
function erasedWhole(line: EntryLine, entry: MsgEntry, logged: Logged): void {
  const { item_hash, sender } = entry.msg;
  if (line.body !== null) {
    const why = `line ${line.line}: entry ${line.pos} holds bytes the file's own erase entry took`;
    logged.warn("EXPORT_LINE_REJECTED", why, item_hash);
  }
  const detail = `entry ${line.pos}, a ${entry.class} record, was erased whole`;
  logged.warn("RECORD_ERASED", detail, item_hash);
  const { pos } = line;
  const place = { pos, at: entry.at, sender };
  logged.erasedWhole.push({ ...place, itemHash: item_hash, class: entry.class, ref: null });
}

/**
 * The part of `line`'s record an erasure took: what a proven erase entry of the file took,
 * whatever the line's mark says, else the line's own mark (checked by `checkErased`).
 */
function takenFrom(line: EntryLine, logged: Logged): "all" | "attachment" | null {
  if (line.erased !== null) checkErased(line, logged.proofs, logged.warn);
  const parts = logged.proofs.get(line.pos);
  if (parts?.has("all") === true || line.erased === "all") return "all";
  return parts !== undefined || line.erased === "attachment" ? "attachment" : null;
}

/** The attachments an erasure left: none once it took them, and bytes still there a fault. */
function attachmentsLeft(
  line: EntryLine,
  taken: "attachment" | null,
  named: string[],
  logged: Logged,
) {
  if (taken === null) return checkAttachments(line, named, logged.warn);
  if (line.attachments.length > 0) {
    const why = `line ${line.line}: entry ${line.pos} holds bytes the file's own erase entry took`;
    logged.warn("EXPORT_LINE_REJECTED", why, (line.entry as MsgEntry).msg.item_hash);
  }
  return new Map<string, Uint8Array>();
}

/** Check 6 for one `msg` entry of the owner's, filed in `logged`. */
function entryRecord(line: EntryLine, logged: Logged): void {
  const entry = line.entry as MsgEntry;
  const taken = takenFrom(line, logged);
  if (taken === "all") return erasedWhole(line, entry, logged);
  if (line.body === null) {
    const why = `line ${line.line}: entry ${line.pos} carries no body and is not marked erased`;
    return logged.warn("EXPORT_LINE_REJECTED", why, entry.msg.item_hash);
  }
  const checked = checkRecord(entry.msg, line.body, logged.owner, entry.class);
  const faulty = typeof checked === "string" ? checked : ownerFault(checked, entry);
  if (faulty !== null) {
    const detail = `line ${line.line}: entry ${line.pos}: ${faulty}`;
    return logged.warn("EXPORT_LINE_REJECTED", detail, entry.msg.item_hash);
  }
  const bound = checked as Bound;
  const named = attachmentsIn(entry.class, bound.content);
  const record: VerifiedRecord = {
    class: entry.class,
    message: messageOf(entry.msg, line.body, bound),
    order: line.line,
    attachments: attachmentsLeft(line, taken, named, logged),
    erased: taken,
    source: "log",
    proven: logged.proven.has(line.pos),
  };
  logged.records.push(record);
}

/** The entry's owner is the body's address exactly as written (`applyEntry`'s rule). */
function ownerFault(content: Bound, entry: MsgEntry): string | null {
  return content.address === entry.owner ? null : "the entry's owner is not the body's address";
}

/** The owner's entries in position order; another owner's are warned and left out. */
function ownersEntries(file: OwnerExportFile, owner: string, warn: Warn): EntryLine[] {
  const mine = file.entries.filter((line) => {
    if (line.entry.owner.toLowerCase() === owner) return true;
    warn("EXPORT_LINE_REJECTED", `line ${line.line}: entry ${line.pos} is another owner's`);
    return false;
  });
  return byPosition(mine);
}

/** Checks 5 and 6 over the owner's entries, in position order. */
function entryRecords(file: OwnerExportFile, mine: readonly EntryLine[], logged: Logged): void {
  const chains: Chains = new Map();
  const genesisLeaf = genesisLeafOf(file);
  for (const line of mine) {
    const gap = chainStep(chains, genesisLeaf, line);
    if (gap !== null) {
      logged.warn("OWNER_CHAIN_GAP", `line ${line.line}: entry ${line.pos}: ${gap}`);
    }
    const { entry } = line;
    if (entry.kind === "msg") entryRecord(line, logged);
    else if (entry.hash !== undefined) erasedExport(entry.hash, logged);
  }
}

function erasedExport(hash: string, logged: Logged): void {
  const detail = `the record ${hash} from before genesis was erased by its hash`;
  logged.warn("RECORD_ERASED", detail, hash);
  const unknown = { pos: null, class: null, ref: null, at: null, sender: null };
  logged.erasedWhole.push({ ...unknown, itemHash: hash });
}

/** A time in Unix milliseconds as an ISO string, or null when it is no date. */
function isoOfMs(ms: unknown): string | null {
  const readable = typeof ms === "number" && Number.isFinite(ms) && Math.abs(ms) <= 8.64e15;
  return readable ? new Date(ms).toISOString() : null;
}

/**
 * How recent the file is (`Newest`): the owner's last entry by position when the file holds one,
 * else the time the log started, when its genesis line is proven.
 */
function newestOf(
  file: OwnerExportFile,
  mine: readonly EntryLine[],
  proven: ReadonlySet<ProvenLine>,
): Newest {
  const last = mine.at(-1);
  if (last !== undefined) {
    return { source: "log", pos: last.pos, at: last.entry.at, proven: proven.has(last) };
  }
  const { genesis } = file;
  const started = genesis !== null && proven.has(genesis) ? isoOfMs(genesis.entry.at) : null;
  return { source: "export", logStartedAt: started };
}

/** The sentence of the limits notice that says how recent the file is. */
function recency(newest: Newest): string {
  if (newest.source === "export") {
    if (newest.logStartedAt === null) {
      return (
        "This file holds no entry of yours in the log, and the time the log started could not " +
        "be checked, so the file does not show how recent it is."
      );
    }
    return (
      `This file holds no entry of yours in the log, which started at ${newest.logStartedAt}. ` +
      "Anything you changed since then may be missing from it."
    );
  }
  if (!newest.proven) {
    return (
      `This file's last entry of yours, which gives itself as entry ${newest.pos} of the log, ` +
      "could not be checked against the log, so the file does not show how recent it is."
    );
  }
  const at = isoOfMs(newest.at) ?? `${newest.at} (Unix milliseconds)`;
  return (
    `This file holds your entries in the log up to entry ${newest.pos}, which the log took at ` +
    `${at}. Anything you changed after that may be missing from it.`
  );
}

/** The check against the public log as the notice names it: its answer, and the RPC asked. */
export type LogShown = {
  log: LogCheck;
  /** The origin of the Solana RPC the newest anchor was read from. */
  rpc: string;
};

/** The one thing the checks cannot show once the check against the public log passed. */
export const UNSHOWN_AFTER_LOG =
  "The checks cannot show one thing: that your projects, permissions and changes to " +
  "deployments from before the log started are all there.";

/**
 * What the check against the public log showed, as the owner reads it: the origin it rests on,
 * how many entries the log held, and what the newest anchor read on Solana was compared with, on
 * whose answer. The form follows the check's own `anchor`: what it was given and held.
 */
export function logCheckedText(log: Extract<LogCheck, { result: "checked" }>, rpc: string): string {
  const anchor =
    log.anchor === "read"
      ? `The newest anchor of any size that the Solana RPC at ${rpc} listed for the log keys ` +
        "that signed this file's checkpoint was no larger than the log served. This rests on " +
        "that RPC's answer; a key it could not be read for, and a log key that took over after " +
        "that checkpoint, were not counted."
      : "The newest anchor on Solana could not be read, so the tool could not check that the " +
        `log at ${log.origin} served its newest checkpoint: this rests on that log alone.`;
  return (
    `Checked against the public log at ${log.origin}, which held ${log.head} entries: this ` +
    "file holds every one of yours among them, and every deployment of yours from before the " +
    `log started. Anything you changed after that may be missing from it. ${anchor}`
  );
}

/**
 * The first warning of every run that reads an owner's export. With the check against the public
 * log checked (the caller passes it only when nothing in the run failed): what that check showed
 * (`logCheckedText`) and the one thing the checks cannot show (spec 2026-12-19 § 4.3). Otherwise
 * the two things its checks cannot show (spec 2026-12-16 § 6), and how recent the file is
 * (`Newest`), for the owner to judge it by.
 */
export function ownerExportLimits(newest: Newest, shown: LogShown | null): RecoveryWarning {
  if (shown?.log.result === "checked") {
    return {
      code: "EXPORT_COMPLETENESS_UNPROVEN",
      detail:
        "Read from your export file. Its checks show that each record in it is genuine. " +
        `${logCheckedText(shown.log, shown.rpc)} ${UNSHOWN_AFTER_LOG}`,
    };
  }
  const held = recency(newest);
  return {
    code: "EXPORT_COMPLETENESS_UNPROVEN",
    detail:
      "Read from your export file. Its checks show that each record in it is genuine, but not " +
      "two things. First, that the file holds your newest records: whoever made it could have " +
      "left out everything after any point. Second, that your records from before the log " +
      `started are all there. ${held}`,
  };
}

/**
 * Checks 2 to 4: the keys, the checkpoint's signer, every entry's inclusion. Answers the
 * checkpoint, where the key chain stands at its size, and the lines proven under it, with their
 * positions, none when it is not trusted.
 */
function checkLog(file: OwnerExportFile, registry: readonly RegistryKey[], warn: Warn) {
  const note = noteOf(file.header.checkpoint, warn);
  const included = checkProofs(file, note, warn);
  const keys = keyStateAt(file, registry, note?.size ?? Number.MAX_SAFE_INTEGER, warn);
  const checkpoint = checkSigners(note, logKeysOf(keys), warn);
  if (note !== null && checkpoint === null) {
    warn("ENTRY_UNPROVEN", "no entry of the file can be proven: its checkpoint is not trusted");
  }
  const provenLines = checkpoint === null ? new Set<ProvenLine>() : included;
  const proven = new Set([...provenLines].map((line) => line.pos));
  return { checkpoint, keys, proven, provenLines };
}

/** The wallet the run recovers, held to the one the header names. */
function checkOwner(file: OwnerExportFile, address: string): string {
  const owner = address.toLowerCase();
  const named = file.header.owner;
  if (named !== null && named !== owner) {
    throw new ExportReadError(`the export was made for ${named}, not ${owner}`);
  }
  return owner;
}

/** The most warnings a check lists beside the reader's; past it, each code's first is listed. */
const MAX_LISTED_WARNINGS = 2 * MAX_LISTED_PROBLEMS;

/**
 * The run's warnings, from the reader's `problems` on, and `warn`, which lists a warning until
 * `MAX_LISTED_WARNINGS` and past it only the first of each code, counting the rest for the
 * summary `unlisted` answers (null when none were left out).
 */
function cappedWarnings(problems: readonly RecoveryWarning[]) {
  const warnings = [...problems];
  const codes = new Set(problems.map((w) => w.code));
  const left = new Map<string, number>();
  const warn: Warn = (code, detail, messageHash) => {
    if (warnings.length < MAX_LISTED_WARNINGS || !codes.has(code)) {
      warnings.push({ code, detail, ...(messageHash === undefined ? {} : { messageHash }) });
    } else {
      left.set(code, (left.get(code) ?? 0) + 1);
    }
    codes.add(code);
  };
  const unlisted = (): RecoveryWarning | null => {
    if (left.size === 0) return null;
    const total = [...left.values()].reduce((sum, n) => sum + n, 0);
    const named = [...left].map(([code, n]) => `${code} ${n}`).join(", ");
    const detail = `${total} more warnings of the checks are not listed (${named})`;
    return { code: "EXPORT_FAULTS_UNLISTED", detail };
  };
  return { warnings, warn, unlisted };
}

/**
 * Checks an owner's export as read by `parseOwnerExport` (spec § 6, checks 2 to 6; check 1 is
 * the reader's), with the registry keys compiled into the tool unless `registry` names others.
 *
 * Args:
 *   file: The file as read; its `problems` follow the limits notice.
 *   address: The wallet the run recovers, in any case.
 *   registry: The registry keys, with their dates, trusted as the root of every key (tests and
 *     drills only).
 *
 * Returns:
 *   `records`: every record of the owner's whose own hash and signature hold, whatever else
 *   failed: records from before genesis first, then the log's in position order; a log record
 *   says whether its entry is `proven`. A record has one place: a copy before genesis of a record
 *   the owner's log holds (or erased by its hash) is refused, and a repeat in the log is warned
 *   (each `EXPORT_LINE_REJECTED`). `erasedWhole`: the records an erasure took whole, each
 *   also a `RECORD_ERASED` warning. `newest`: how recent the file is (`Newest`).
 *   `warnings`: the limits notice (`EXPORT_COMPLETENESS_UNPROVEN`) first, then one per fault.
 *   `checkpoint`: the checkpoint and the log keys in force at its size that signed it, or null.
 *   `keys`: where the key chain stands at the checkpoint's size (`keyStateAt`).
 *
 * Throws:
 *   ExportReadError when the header names another wallet.
 */
export function verifyOwnerExport(
  file: OwnerExportFile,
  address: string,
  registry: readonly RegistryKey[] = REGISTRY_KEYS,
): OwnerExportCheck {
  const owner = checkOwner(file, address);
  const { warnings, warn, unlisted } = cappedWarnings(file.problems);
  const { pending } = file.header;
  if (pending !== null && pending > 0) {
    warn("EXPORT_PENDING", `${pending} of your entries lie above the checkpoint, not in the file`);
  }
  const { checkpoint, keys, proven, provenLines } = checkLog(file, registry, warn);
  const mine = ownersEntries(file, owner, warn);
  const logged: Logged = {
    owner,
    proven,
    proofs: erasuresOf(mine, proven),
    records: [],
    erasedWhole: [],
    warn,
  };
  const elsewhere = { erased: erasedByHash(mine, proven), logged: loggedHashes(mine, warn) };
  const exported = exportRecords(file.exports, owner, elsewhere, warn);
  entryRecords(file, mine, logged);
  const records = [...exported, ...logged.records];
  const newest = newestOf(file, mine, provenLines);
  const left = unlisted();
  if (left !== null) warnings.push(left);
  warnings.unshift(ownerExportLimits(newest, null));
  const erasedWhole = logged.erasedWhole;
  return { records, warnings, checkpoint, keys, newest, erasedWhole };
}
