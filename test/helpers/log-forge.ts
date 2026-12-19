import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { Wallet } from "ethers";
import { base58, formatLogAnchor } from "../../src/solana-anchor.js";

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
  /** The line it is written as; `log` is an entry only the log holds, with no line in the file. */
  kind: "genesis" | "key" | "entry" | "log";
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

/** A log forged from slots: its file, its entries' bytes, its size and root. */
export type ForgedLog = { text: string; entries: Buffer[]; size: number; root: string };

/**
 * The log of `slots`, every entry renumbered and rechained (`oseq`, `oprev`), and its file: the
 * checkpoint over all of them signed with `seed`, a line for each slot but those of kind `log`,
 * and `exports` and `header` as given (the original's by default).
 */
export function forgeLog(
  text: string,
  slots: readonly Slot[],
  opts: { exports?: Line[]; seed?: Buffer } = {},
): ForgedLog {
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
  const root = rootOf(leaves);
  const header = { ...original.header, checkpoint: signedNote(leaves.length, root, opts.seed) };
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
  const lines = [header, ...of("genesis"), ...of("key"), ...exports, ...of("entry")];
  return { text: withEnd(lines), entries: bytes, size: leaves.length, root };
}

/** The file of `forgeLog`. */
export function rebuilt(
  text: string,
  slots: readonly Slot[],
  opts: { exports?: Line[]; seed?: Buffer } = {},
): string {
  return forgeLog(text, slots, opts).text;
}

/**
 * A `project` entry of `owner`'s that only the log holds, cheap to make: its envelope is
 * well-formed and signed by no one. `pad` bytes of filler in its `chain` make it larger.
 */
export function padSlot(owner: string, i: number, pad = 0): Slot {
  const item_hash = sha256(Buffer.from(`pad ${i}`, "utf8")).toString("hex");
  const chain = pad > 0 ? "x".repeat(pad) : "ETH";
  const signature = `0x${"ab".repeat(65)}`;
  const msg = {
    chain,
    sender: owner,
    type: "POST",
    item_hash,
    signature,
    scheme: "eip191-secp256k1",
  };
  const at = 1_764_000_070_000 + i;
  const head = { v: 1, pos: 0, kind: "msg", at, owner, oseq: 0, oprev: "" };
  return { entry: { ...head, msg, class: "project" }, kind: "log", extra: {} };
}

/** The entry bundle of `entries`: each behind its big-endian uint16 length. */
export function bundleBytes(entries: readonly Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(entries.reduce((sum, entry) => sum + 2 + entry.length, 0));
  let offset = 0;
  for (const entry of entries) {
    out[offset] = entry.length >> 8;
    out[offset + 1] = entry.length & 0xff;
    out.set(entry, offset + 2);
    offset += 2 + entry.length;
  }
  return out;
}

/** Where the fake mirror answers. */
export const MIRROR = "https://log.example/records-log";
/**
 * A hostile answer to one path: an HTTP status with no body, these bytes in place of the honest
 * ones, a redirect (refused when the request says `redirect: "error"`, followed to the honest
 * answer by default), no answer until the request's signal aborts, or a 200 whose body never
 * sends a byte, whatever the signal.
 */
export type MirrorFault =
  { status: number } | { bytes: Uint8Array<ArrayBuffer> } | "redirect" | "stall" | "stall-body";
export type MirrorRequest = { url: string; init: RequestInit | undefined };

const BUNDLE_PATH = /^tile\/entries\/((?:x[0-9]{3}\/)*[0-9]{3})(?:\.p\/([0-9]{1,3}))?$/;

/** What the fake mirror serves: the log's entries, start state, checkpoint and bodies by hash. */
export type MirroredLog = {
  entries: readonly Uint8Array[];
  start: Uint8Array;
  /** The log's own signed checkpoint; a 404 when absent. */
  head?: string;
  bodies?: ReadonlyMap<string, string>;
};

/** The honest answer to `path`: a bundle within the log, a file of the log, else a 404. */
function honest(log: MirroredLog, path: string) {
  if (path === "start-state.json") return new Response(new Uint8Array(log.start));
  if (path === "checkpoint" && log.head !== undefined) return new Response(log.head);
  const body = path.startsWith("body/") ? log.bodies?.get(path.slice(5)) : undefined;
  if (body !== undefined) return new Response(body);
  const match = BUNDLE_PATH.exec(path);
  if (match === null) return new Response("{}", { status: 404 });
  const index = Number((match[1] ?? "").replaceAll("x", "").replaceAll("/", ""));
  const width = match[2] === undefined ? 256 : Number(match[2]);
  const first = index * 256;
  if (first + width > log.entries.length) return new Response("{}", { status: 404 });
  return new Response(bundleBytes(log.entries.slice(first, first + width)));
}

function stalled(init: RequestInit | undefined): Promise<Response> {
  return new Promise((_, reject) => {
    const signal = init?.signal;
    signal?.addEventListener("abort", () => reject(signal.reason), { once: true });
  });
}

function faulty(fault: MirrorFault, init: RequestInit | undefined, honestAnswer: () => Response) {
  if (fault === "stall") return stalled(init);
  if (fault === "stall-body") {
    return new Response(new ReadableStream({ pull: () => new Promise<void>(() => undefined) }));
  }
  if (fault === "redirect") {
    if (init?.redirect === "error") {
      throw new TypeError("fetch failed", { cause: new Error("unexpected redirect") });
    }
    if (init?.redirect === "manual") return new Response(null, { status: 302 });
    return honestAnswer();
  }
  if ("status" in fault) return new Response("{}", { status: fault.status });
  return new Response(fault.bytes);
}

/**
 * A mirror of `log` as `records-log-mirror.ts` serves it, at `MIRROR`: entry bundles by path,
 * full or partial, `start-state.json`, `checkpoint` and `body/<hash>`, each answer a few
 * milliseconds later; `faults` replace the answer to a path (relative to `MIRROR`). Records each
 * request and the most in flight.
 */
export function fakeMirror(log: MirroredLog, faults: Readonly<Record<string, MirrorFault>> = {}) {
  const requests: MirrorRequest[] = [];
  let inFlight = 0;
  let maxInFlight = 0;
  const answer = (url: string, init: RequestInit | undefined) => {
    if (!url.startsWith(`${MIRROR}/`)) return new Response("{}", { status: 404 });
    const path = url.slice(MIRROR.length + 1);
    const fault = faults[path];
    if (fault === undefined) return honest(log, path);
    return faulty(fault, init, () => honest(log, path));
  };
  const fetchImpl = (async (input: string | URL | Request, init?: RequestInit) => {
    const url = String(input);
    requests.push({ url, init });
    inFlight += 1;
    maxInFlight = Math.max(maxInFlight, inFlight);
    try {
      await new Promise((resolve) => setTimeout(resolve, 2));
      return await answer(url, init);
    } finally {
      inFlight -= 1;
    }
  }) as typeof fetch;
  return { fetchImpl, requests, maxInFlight: () => maxInFlight };
}

/** A log the check can be run against, and the file cut from it. */
export type CheckableLog = {
  /** The file, cut at the checkpoint before the entries of `above`. */
  text: string;
  /** What the fake mirror serves: every entry, `above` included, and the log's own checkpoint. */
  mirrored: MirroredLog;
};

/**
 * The log of `slots`, its genesis committing to a start state that lists every deployment export
 * line of the file under the file's owner (or `deployments` when given), the file cut from it,
 * and the log grown by the entries of `above` as the fake mirror serves it.
 */
export function checkableLog(
  text: string,
  slots: Slot[],
  opts: { above?: Slot[]; exports?: Line[]; deployments?: Record<string, string> } = {},
): CheckableLog {
  const { exports, header } = slotsOf(text);
  const lines: Line[] = opts.exports ?? exports;
  const deployments =
    opts.deployments ??
    Object.fromEntries(
      lines
        .filter((line) => line.class === "deployment")
        .map((line) => [line.envelope.item_hash, header.owner]),
    );
  const start = Buffer.from(
    JSON.stringify({ permissions: {}, hashes: [], lines: [], locked: [], deployments }),
  );
  (slots[0] as Slot).entry["start"] = sha256(start).toString("hex");
  const file = forgeLog(text, slots, opts.exports === undefined ? {} : { exports: lines });
  const grown = forgeLog(text, [...slots, ...(opts.above ?? [])], { exports: lines });
  const head = signedNote(grown.size, grown.root);
  return { text: file.text, mirrored: { entries: grown.entries, start, head } };
}

function rpcJson(value: unknown): Response {
  return new Response(JSON.stringify(value), { headers: { "content-type": "application/json" } });
}

/** The signature of the `n`th anchor, 64 bytes, as the RPC lists one. */
const anchorSig = (n: number) => base58(Buffer.from([0x80, n, ...Buffer.alloc(62, 0x5a)]));

/** The transaction the log key paid for, signed `signature`, its memo `memo`. */
function anchorTx(payer: string, signature: string, memo: string) {
  const program = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr";
  return {
    blockTime: 1_765_000_000,
    slot: 1,
    meta: { err: null, fee: 5000 },
    transaction: {
      signatures: [signature],
      message: {
        accountKeys: [
          { pubkey: payer, signer: true, writable: true },
          { pubkey: program, signer: false },
        ],
        instructions: [{ parsed: memo, program: "spl-memo", programId: program }],
      },
    },
  };
}

/**
 * A Solana RPC that answers 20 ms late: the transactions of the key of `LOG_SEED` anchor
 * `anchors`, newest first, each paid for by that key; with none, every request fails. Each
 * request and answer is pushed onto `events`.
 */
export function fakeSolanaRpc(
  anchors: readonly { size: number; root: string }[],
  events: string[] = [],
): typeof fetch {
  const payer = base58(Buffer.from(logKeyOf(LOG_SEED), "hex"));
  const memos = anchors.map((anchor) => formatLogAnchor(anchor));
  return async (_input, init) => {
    events.push("rpc:asked");
    await new Promise((resolve) => setTimeout(resolve, 20));
    events.push("rpc:answered");
    if (anchors.length === 0) throw new Error("the RPC is down");
    const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: [string] };
    const { id, method } = body;
    if (method !== "getSignaturesForAddress") {
      const n = memos.findIndex((_, i) => anchorSig(i) === body.params[0]);
      return rpcJson({
        jsonrpc: "2.0",
        id,
        result: anchorTx(payer, body.params[0], memos[n] ?? ""),
      });
    }
    const rows = memos.map((memo, i) => ({
      signature: anchorSig(i),
      slot: 1,
      err: null,
      memo: `[${Buffer.byteLength(memo)}] ${memo}`,
      blockTime: 1_765_000_000,
      confirmationStatus: "finalized",
    }));
    return rpcJson({ jsonrpc: "2.0", id, result: rows });
  };
}
