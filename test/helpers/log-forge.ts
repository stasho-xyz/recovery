import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { Wallet } from "ethers";

/**
 * What only the holder of the log key could make: the fixture's log rebuilt with its throwaway
 * log seed, so that the tool's tests can hold rules that no honest log can break (a key record
 * the admission rule refuses, an erase that names an export line the file still holds).
 */

/** A line of the file read back as plain JSON. */
export type Line = any;

const ORIGIN = "stasho.xyz/records-log";
/** The fixture's throwaway log seed, as the backend tests' `logSeed`. */
export const LOG_SEED = Buffer.from(Uint8Array.from({ length: 32 }, (_, i) => 0xb0 + i));
export const REGISTRY_WALLET = new Wallet(`0x${"a1".repeat(32)}`);

/** One entry of the rebuilt log: the entry as JSON, its line's kind and its other fields. */
export type Slot = {
  entry: Record<string, unknown>;
  kind: "genesis" | "key" | "entry";
  extra: Record<string, unknown>;
  /** The slot an erase by position names; its position follows the slot's. */
  target?: Slot;
  /** Fields set on the entry after it is rechained, to break its links on purpose. */
  override?: Record<string, unknown>;
};

export function linesOf(text: string): Line[] {
  return text
    .slice(0, -1)
    .split("\n")
    .map((line) => JSON.parse(line) as Line);
}

export function textOf(lines: readonly Line[]): string {
  return lines.map((line) => `${JSON.stringify(line)}\n`).join("");
}

function sha256(...parts: Uint8Array[]): Buffer {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
}

/** The text with its `end` line made over every line before it. */
export function withEnd(lines: readonly Line[]): string {
  const body = textOf(lines);
  const counts: Record<string, number> = { key: 0, export: 0, entry: 0 };
  for (const line of lines) {
    if (line.kind in counts) counts[line.kind] = (counts[line.kind] ?? 0) + 1;
  }
  const digest = sha256(Buffer.from(body, "utf8")).toString("hex");
  return body + `${JSON.stringify({ kind: "end", counts, sha256: digest })}\n`;
}

const leafOf = (bytes: Uint8Array): string => sha256(Uint8Array.of(0), bytes).toString("hex");

function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function rootOf(leaves: readonly string[]): string {
  if (leaves.length === 1) return leaves[0] ?? "";
  const k = split(leaves.length);
  const [left, right] = [rootOf(leaves.slice(0, k)), rootOf(leaves.slice(k))];
  return sha256(Uint8Array.of(1), Buffer.from(left, "hex"), Buffer.from(right, "hex")).toString(
    "hex",
  );
}

function pathOf(index: number, leaves: readonly string[]): string[] {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (index < k) return [...pathOf(index, leaves.slice(0, k)), rootOf(leaves.slice(k))];
  return [...pathOf(index - k, leaves.slice(k)), rootOf(leaves.slice(0, k))];
}

/** A signed checkpoint note of `size` and `root`, signed by the Ed25519 key of `seed`. */
export function signedNote(size: number, root: string, seed: Buffer = LOG_SEED): string {
  const body = `${ORIGIN}\n${size}\n${Buffer.from(root, "hex").toString("base64")}\n`;
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  const keyId = sha256(Buffer.from(ORIGIN), Uint8Array.of(0x0a, 0x01), publicKey).subarray(0, 4);
  const signature = sign(null, Buffer.from(body, "utf8"), key);
  return `${body}\n— ${ORIGIN} ${Buffer.concat([keyId, signature]).toString("base64")}\n`;
}

/** The public key of the Ed25519 key of `seed`, as hex. */
export function logKeyOf(seed: Buffer): string {
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPublicKey(createPrivateKey({ key: der, format: "der", type: "pkcs8" }));
  return key.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
}

/** `body` signed by `wallet` as an ETH message of `type`: its envelope. */
export function signedEnvelope(wallet: Wallet, type: string, body: string) {
  const item_hash = sha256(Buffer.from(body, "utf8")).toString("hex");
  const sender = wallet.address;
  const signature = wallet.signMessageSync(["ETH", sender, type, item_hash].join("\n"));
  return { chain: "ETH", sender, type, item_hash, signature };
}

const decode = (b64: string) => JSON.parse(Buffer.from(b64, "base64").toString("utf8"));

/** The entries of `text` as slots in position order, its export lines and its header. */
export function slotsOf(text: string): { slots: Slot[]; exports: Line[]; header: Line } {
  const lines = linesOf(text);
  const slots: Slot[] = [];
  for (const { kind, pos, entry, path: _path, ...extra } of lines) {
    if (typeof entry === "string") slots[pos] = { entry: decode(entry), kind, extra };
  }
  for (const slot of slots) {
    const target = slot.entry["target"];
    if (typeof target === "number") slot.target = slots[target] as Slot;
  }
  return { slots, exports: lines.filter((l) => l.kind === "export"), header: lines[0] };
}

/**
 * A key record by `signer` that `role` gains (`add`) or loses `key`, written under `owner`
 * (the signer's address by default), its body `format`ted by `JSON.stringify` unless given.
 */
export function keySlot(
  signer: Wallet,
  change: { role: string; key: string; action: string; scheme?: string },
  opts: { owner?: string; address?: string; body?: (fields: object) => string } = {},
): Slot {
  const owner = opts.owner ?? signer.address;
  const scheme = change.scheme ?? (change.role === "log" ? "ed25519" : "secp256k1-address");
  const content = { role: change.role, key: change.key, action: change.action, scheme };
  const address = opts.address ?? owner;
  const fields = { address, time: 1_764_000_100, type: "stasho-log-key", content };
  const body = (opts.body ?? JSON.stringify)(fields);
  const msg = { ...signedEnvelope(signer, "POST", body), scheme: "eip191-secp256k1" };
  const head = { v: 1, pos: 0, kind: "msg", at: 1_764_000_060_000, owner, oseq: 0, oprev: "" };
  return { entry: { ...head, msg, class: "log-key" }, kind: "key", extra: { body } };
}

/** An erase by hash of the export record `hash`, under `owner`. */
export function eraseByHashSlot(owner: string, hash: string): Slot {
  const head = { v: 1, pos: 0, kind: "erase", at: 1_764_000_060_000, owner, oseq: 0, oprev: "" };
  return {
    entry: { ...head, hash, reason: "owner-request", part: "all" },
    kind: "entry",
    extra: {},
  };
}

/** An erase of `part` of the entry of `target`, under the target's owner. */
export function eraseSlot(target: Slot, part: "all" | "attachment"): Slot {
  const owner = target.entry["owner"];
  const head = { v: 1, pos: 0, kind: "erase", at: 1_764_000_060_000, owner, oseq: 0, oprev: "" };
  const entry = { ...head, target: 0, reason: "takedown", part };
  return { entry, kind: "entry", extra: {}, target };
}

/**
 * The file of `slots`, every entry renumbered and rechained (`oseq`, `oprev`), the checkpoint
 * over all of them signed with `seed`, and `exports` and `header` as given (the original's by
 * default).
 */
export function rebuilt(
  text: string,
  slots: readonly Slot[],
  opts: { exports?: Line[]; seed?: Buffer } = {},
): string {
  const original = slotsOf(text);
  const chains = new Map<string, { oseq: number; last: string }>();
  const bytes: Buffer[] = [];
  slots.forEach((slot, pos) => {
    const entry = slot.entry;
    entry["pos"] = pos;
    if (slot.target !== undefined) entry["target"] = slots.indexOf(slot.target);
    if (entry["kind"] !== "genesis") {
      const owner = String(entry["owner"]).toLowerCase();
      const at = chains.get(owner) ?? { oseq: 0, last: leafOf(bytes[0] as Buffer) };
      [entry["oseq"], entry["oprev"]] = [at.oseq, at.last];
    }
    Object.assign(entry, slot.override ?? {});
    bytes.push(Buffer.from(JSON.stringify(entry), "utf8"));
    if (entry["kind"] !== "genesis") {
      const last = leafOf(bytes[pos] as Buffer);
      chains.set(String(entry["owner"]).toLowerCase(), { oseq: Number(entry["oseq"]) + 1, last });
    }
  });
  const leaves = bytes.map(leafOf);
  const header = {
    ...original.header,
    checkpoint: signedNote(leaves.length, rootOf(leaves), opts.seed),
  };
  const lineOf = (slot: Slot, pos: number) => ({
    kind: slot.kind,
    pos,
    entry: (bytes[pos] as Buffer).toString("base64"),
    path: pathOf(pos, leaves),
    ...slot.extra,
  });
  const of = (kind: Slot["kind"]) =>
    slots.flatMap((slot, pos) => (slot.kind === kind ? [lineOf(slot, pos)] : []));
  const exports = opts.exports ?? original.exports;
  return withEnd([header, ...of("genesis"), ...of("key"), ...exports, ...of("entry")]);
}
