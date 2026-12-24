/**
 * A port of `@stasho/records-log`'s entry codec (`entry.ts`): this tool is published alone and
 * imports no workspace package. The backend's `recovery-owner-export.test.ts` holds it equal to
 * `parseEntry`, on acceptances and on refusals.
 */

/** A `msg` entry's envelope: the four signed fields, the signature, and its scheme. */
export type EntryEnvelope = {
  chain: string;
  sender: string;
  type: string;
  item_hash: string;
  signature: string;
  scheme: string;
};
export type GenesisEntry = {
  v: 1;
  pos: 0;
  kind: "genesis";
  at: number;
  origin: string;
  manifest: string;
  start: string;
  tool: string;
  count: number;
  registry: string;
};
type OwnerHead = { v: 1; pos: number; at: number; owner: string; oseq: number; oprev: string };
export type MsgEntry = OwnerHead & { kind: "msg"; msg: EntryEnvelope; class: string };
/** An `erase` entry: it names a `target` position, or a `hash` of the export, never both. */
export type EraseEntry = OwnerHead & {
  kind: "erase";
  reason: string;
  part: "attachment" | "all";
} & ({ target: number; hash?: never } | { hash: string; target?: never });
export type LogEntry = GenesisEntry | MsgEntry | EraseEntry;

const RECORD_CLASSES = [
  "permissions",
  "project",
  "deployment",
  "deployment-amend",
  "agent-key-event",
  "vm",
  "export-reminder",
  "terms",
  "case",
  "trial",
  "audit-anchor",
  "update-batch",
  "update-report",
  "vm-pubkey",
  "log-key",
];
const ERASE_REASONS = ["owner-request", "takedown", "legal"];
const MAX_ENTRY_BYTES = 65_535;
const HASH = /^[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const ENTRY_SIGNATURE = /^(0x)?[0-9a-fA-F]{130}$/;

type Check = (value: unknown) => boolean;
type Fields = Readonly<Record<string, Check>>;

const matches =
  (pattern: RegExp): Check =>
  (v) =>
    typeof v === "string" && pattern.test(v);
const oneOf =
  (values: readonly unknown[]): Check =>
  (v) =>
    values.includes(v);
const isString: Check = (v) => typeof v === "string";
const isCount: Check = (v) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isHash = matches(HASH);
const isAddress = matches(ADDRESS);

const ENVELOPE_FIELDS: Fields = {
  chain: isString,
  sender: isAddress,
  type: isString,
  item_hash: isHash,
  signature: matches(ENTRY_SIGNATURE),
  scheme: oneOf(["eip191-secp256k1"]),
};
const HEAD_FIELDS: Fields = { v: oneOf([1]), pos: isCount, kind: isString, at: isCount };
const OWNER_FIELDS: Fields = { owner: isAddress, oseq: isCount, oprev: isHash };
const ERASE_TAIL: Fields = { reason: oneOf(ERASE_REASONS), part: oneOf(["attachment", "all"]) };
const ENTRY_FIELDS: Readonly<Record<LogEntry["kind"], Fields>> = {
  genesis: {
    ...HEAD_FIELDS,
    origin: isString,
    manifest: isHash,
    start: isHash,
    tool: isString,
    count: isCount,
    registry: isAddress,
  },
  msg: { ...HEAD_FIELDS, ...OWNER_FIELDS, msg: isRecord, class: oneOf(RECORD_CLASSES) },
  erase: { ...HEAD_FIELDS, ...OWNER_FIELDS, target: isCount, ...ERASE_TAIL },
};
const ERASE_BY_HASH_FIELDS: Fields = {
  ...HEAD_FIELDS,
  ...OWNER_FIELDS,
  hash: isHash,
  reason: ERASE_TAIL["reason"] as Check,
  part: oneOf(["all"]),
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function refuse(reason: string): never {
  throw new Error(`log entry: ${reason}`);
}

/** `value` holds exactly `fields`, each passing its check; `name` prefixes a refusal. */
function checkFields(value: unknown, fields: Fields, name: string): Record<string, unknown> {
  if (!isRecord(value)) refuse(`${name} is not an object`);
  for (const key of Object.keys(value)) {
    if (!Object.hasOwn(fields, key)) refuse(`unknown field ${name}.${key}`);
  }
  for (const [key, check] of Object.entries(fields)) {
    if (!Object.hasOwn(value, key)) refuse(`missing field ${name}.${key}`);
    if (!check(value[key])) refuse(`invalid field ${name}.${key}`);
  }
  return value;
}

function pick(source: Record<string, unknown>, fields: Fields): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const key of Object.keys(fields)) out[key] = source[key];
  return out;
}

function fieldsOf(record: Record<string, unknown>): Fields {
  const kind = record["kind"];
  if (kind !== "genesis" && kind !== "msg" && kind !== "erase") refuse("invalid field kind");
  if (kind !== "erase") return ENTRY_FIELDS[kind];
  if (Object.hasOwn(record, "target") === Object.hasOwn(record, "hash")) {
    refuse("an erase names exactly one of target and hash");
  }
  return Object.hasOwn(record, "hash") ? ERASE_BY_HASH_FIELDS : ENTRY_FIELDS.erase;
}

function decodeEntry(bytes: Uint8Array): Record<string, unknown> {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    refuse("bytes are not valid UTF-8");
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    refuse("not valid JSON");
  }
  if (!isRecord(value)) refuse("entry is not an object");
  return value;
}

/**
 * Reads the entry stored at `leafIndex`, accepting only the exact bytes the log writes, as
 * `@stasho/records-log`'s `parseEntry` does.
 *
 * Throws:
 *   Error naming the first rule the bytes break.
 */
export function parseLogEntry(bytes: Uint8Array, leafIndex: number): LogEntry {
  if (bytes.length > MAX_ENTRY_BYTES) refuse(`entry is over ${MAX_ENTRY_BYTES} bytes`);
  const record = decodeEntry(bytes);
  const fields = fieldsOf(record);
  checkFields(record, fields, "entry");
  if (record["kind"] === "msg") checkFields(record["msg"], ENVELOPE_FIELDS, "msg");
  const entry = record as LogEntry;
  checkPlace(entry, leafIndex);
  const canonical = pick(record, fields);
  if (entry.kind === "msg") canonical["msg"] = pick(entry.msg, ENVELOPE_FIELDS);
  if (!Buffer.from(JSON.stringify(canonical), "utf8").equals(bytes)) {
    refuse("bytes are not canonical: whitespace, key order, duplicates or numbers");
  }
  return entry;
}

/** The entry sits at `leafIndex`, genesis at 0 alone, and an erase names an earlier position. */
function checkPlace(entry: LogEntry, leafIndex: number): void {
  if (entry.pos !== leafIndex) refuse(`pos ${entry.pos} is not leaf index ${leafIndex}`);
  if ((entry.kind === "genesis") !== (entry.pos === 0)) refuse("genesis is position 0 only");
  if (entry.kind === "erase" && entry.target !== undefined && entry.target >= entry.pos) {
    refuse("an erase target is not lower than its position");
  }
}
