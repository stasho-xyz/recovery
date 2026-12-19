import { leafHash, readCheckpoint } from "./log-proof.js";
import type { MsgEntry } from "./log-entry.js";
import type { EntryLine, KeyLine, OwnerExportFile, ProvenLine } from "./owner-export.js";
import { bindContent, signatureRecoversSender } from "./trust.js";

/**
 * Checks 2 and 3 of an owner's export (spec 2026-12-16-owner-export § 6): the registry key and
 * the key records folded in position order, and the checkpoint's signer; and the chain rule they
 * share with check 5.
 */

export type Checkpoint = { size: number; root: string; logKeys: Uint8Array[] };
export type Note = ReturnType<typeof readCheckpoint>;
export type Warn = (code: string, detail: string, messageHash?: string) => void;

const HASH = /^[0-9a-f]{64}$/;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const ROLES = ["registry", "log", "delegate", "records", "vm-authority"];
/** The one scheme a key record names for each role (`KEY_SCHEMES` of the package). */
const KEY_SCHEMES: Readonly<Record<string, string>> = {
  registry: "secp256k1-address",
  log: "ed25519",
  delegate: "secp256k1-address",
  records: "secp256k1-address",
  "vm-authority": "secp256k1-address",
};
const KEY_RECORD_FIELDS = ["address", "time", "content", "type"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Whether `value` is an object holding exactly the fields `names`. */
function hasExactly(value: unknown, names: readonly string[]): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const held = Object.keys(value);
  return held.length === names.length && names.every((name) => held.includes(name));
}

/** The checkpoint note, or null after a `CHECKPOINT_INVALID` when it cannot be read. */
export function noteOf(text: string | null, warn: Warn): Note | null {
  if (text === null) return null;
  try {
    return readCheckpoint(text);
  } catch (error) {
    warn(
      "CHECKPOINT_INVALID",
      `the header's checkpoint cannot be read: ${(error as Error).message}`,
    );
    return null;
  }
}

/** Where each owner's chain stands: its next `oseq` and its newest leaf (genesis's, or null). */
export type Chains = Map<string, { oseq: number; last: string | null }>;

/**
 * Check 5's rule, for any owner: the entry is its owner's next, `oseq` one on and `oprev` the
 * leaf of its previous entry (genesis's for the first). Answers why not, or null; either way
 * the chain moves on from this entry.
 */
export function chainStep(
  chains: Chains,
  genesisLeaf: string | null,
  line: ProvenLine<MsgEntry | EntryLine["entry"]>,
) {
  const { entry } = line;
  const owner = entry.owner.toLowerCase();
  const at = chains.get(owner) ?? { oseq: 0, last: genesisLeaf };
  chains.set(owner, { oseq: entry.oseq + 1, last: leafHash(line.bytes) });
  if (entry.oseq !== at.oseq) return `oseq ${entry.oseq} where ${at.oseq} was due`;
  if (at.last === null) return "its first link cannot be checked: the file has no genesis line";
  if (entry.oprev !== at.last) return "oprev is not the leaf of the owner's previous entry";
  return null;
}

/** The genesis leaf, or null when the file has no genesis line. */
export function genesisLeafOf(file: OwnerExportFile): string | null {
  return file.genesis === null ? null : leafHash(file.genesis.bytes);
}

export function byPosition<T extends { pos: number }>(lines: readonly T[]): T[] {
  return [...lines].sort((a, b) => a.pos - b.pos);
}

/** The fields of a key record (`readKeyRecord` of the package), or why it is refused. */
function readKeyRecord(content: unknown): KeyChange | string {
  if (!hasExactly(content, ["role", "key", "action", "scheme"])) {
    return "content is not role, key, action and scheme";
  }
  const { role, key, action, scheme } = content;
  if (typeof role !== "string" || !ROLES.includes(role)) return "unknown key role";
  if (action !== "add" && action !== "retire") return "key action is not add or retire";
  const fault = keyFormFault(role, key, scheme);
  if (fault !== null) return fault;
  return { role, key: (key as string).toLowerCase(), add: action === "add" };
}

/** Why `key` and `scheme` are not of `role`'s one form and scheme, or null. */
function keyFormFault(role: string, key: unknown, scheme: unknown): string | null {
  const form = role === "log" ? HASH : ADDRESS;
  if (typeof key !== "string" || !form.test(key)) return "key has the wrong form for its role";
  return scheme === KEY_SCHEMES[role] ? null : `key scheme is not ${KEY_SCHEMES[role]}`;
}

/** One key record's change: `role` gains `key`, or loses it. */
type KeyChange = { role: string; key: string; add: boolean };

/** The keys in force: the registry key, and every other role's valid keys. */
type KeySet = { registry: string | null; valid: Map<string, Set<string>> };

/** Why the key record of `line` is not one the registry key in force signed, or its fields. */
function readSignedKey(line: KeyLine, keys: KeySet): KeyChange | string {
  const { msg, owner } = line.entry;
  const signer = msg.sender.toLowerCase();
  if (keys.registry === null || signer !== keys.registry) {
    return "not signed by the registry key in force";
  }
  if (owner.toLowerCase() !== signer) return "not written under the registry key's own address";
  if (msg.chain !== "ETH" || msg.type !== "POST") return "not an ETH POST";
  const bound = bindContent({ item_content: line.body, item_hash: msg.item_hash, type: msg.type });
  if ("reason" in bound) return bound.reason;
  if (!signatureRecoversSender(msg)) return "signature does not recover sender";
  return readKeyBody(line.body, owner);
}

/** A key record's body, today's shape in canonical JSON, written under `owner` exactly. */
function readKeyBody(text: string, owner: string): KeyChange | string {
  const body: unknown = JSON.parse(text);
  if (!hasExactly(body, KEY_RECORD_FIELDS) || JSON.stringify(body) !== text) {
    return "body is not a key record's address, time, content and type in canonical JSON";
  }
  if (body["type"] !== "stasho-log-key") return "body is not a key record";
  if (body["address"] !== owner) return "the body's address is not the entry's owner";
  return readKeyRecord(body["content"]);
}

/** Folds one key record that holds into `keys`, or answers why it cannot be folded. */
function foldKey(line: KeyLine, keys: KeySet): string | null {
  const read = readSignedKey(line, keys);
  if (typeof read === "string") return read;
  return read.role === "registry" ? replaceRegistry(read, keys) : changeKey(read, keys);
}

/** The registry key is replaced by an add of another key, never retired. */
function replaceRegistry({ key, add }: KeyChange, keys: KeySet): string | null {
  if (!add) return "the registry key is replaced by an add, never retired";
  if (keys.registry === key) return "key is already valid for its role";
  keys.registry = key;
  return null;
}

/** A key of any other role is added when not valid, and retired when valid. */
function changeKey({ role, key, add }: KeyChange, keys: KeySet): string | null {
  const valid = keys.valid.get(role) ?? new Set<string>();
  if (add === valid.has(key)) return add ? "key is already valid for its role" : "key is not valid";
  keys.valid.set(role, valid);
  if (add) valid.add(key);
  else valid.delete(key);
  return null;
}

/**
 * Check 2: genesis names a registry key of `registry`, and each key record below `size` is
 * signed by the registry key in force and follows the registry's chain. Answers the log keys in
 * force at `size`, as lowercase hex.
 */
export function foldKeys(
  file: OwnerExportFile,
  registry: readonly string[],
  size: number,
  warn: Warn,
): string[] {
  const keys: KeySet = { registry: trustedRegistry(file, registry, warn), valid: new Map() };
  const chains: Chains = new Map();
  const genesisLeaf = genesisLeafOf(file);
  for (const line of byPosition(file.keys).filter((key) => key.pos < size)) {
    const gap = chainStep(chains, genesisLeaf, line);
    const fault = gap ?? foldKey(line, keys);
    if (fault !== null) {
      warn("LOG_KEYS_UNTRUSTED", `line ${line.line}: key record ${line.pos}: ${fault}`);
    }
  }
  return [...(keys.valid.get("log") ?? [])];
}

/** The registry key genesis names, when `registry` trusts it; else null, warned. */
function trustedRegistry(file: OwnerExportFile, registry: readonly string[], warn: Warn) {
  if (file.genesis === null) return null;
  const named = file.genesis.entry.registry.toLowerCase();
  if (registry.some((key) => key.toLowerCase() === named)) return named;
  warn("LOG_KEYS_UNTRUSTED", `genesis names registry key ${named}, not trusted here`);
  return null;
}

/** Check 3: the note is signed by a log key in force at its size; answers those that signed. */
export function checkSigners(
  note: Note | null,
  logKeys: readonly string[],
  warn: Warn,
): Checkpoint | null {
  if (note === null) return null;
  const signers = logKeys
    .map((key) => Uint8Array.from(Buffer.from(key, "hex")))
    .filter((key) => note.signedBy(key));
  if (signers.length === 0) {
    warn("CHECKPOINT_INVALID", `no log key in force at size ${note.size} signed the checkpoint`);
    return null;
  }
  return { size: note.size, root: note.root, logKeys: signers };
}
