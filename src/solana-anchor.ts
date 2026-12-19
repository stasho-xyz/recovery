import { endpointRefusal, originOf, readCapped } from "./http.js";

/**
 * Check 7 of an owner's export (spec 2026-12-16-owner-export § 6): a transaction on Solana
 * carries the checkpoint's size and root, succeeded, and was paid for by a log key in force at
 * that size (Decision #709: anyone can write the same text, only the payer tells the log's own
 * anchor). Plain JSON-RPC over `fetch`; the tool cannot check a Solana signature itself, so every
 * answer rests on the RPC it asks.
 */

/** The RPC asked when the owner names none. */
export const DEFAULT_SOLANA_RPC = "https://api.mainnet-beta.solana.com";
/** Signatures asked for per listing call. */
export const ANCHOR_PAGE = 1_000;
/** Listing calls per log key at most. */
export const ANCHOR_PAGES = 20;
/** Transactions fetched per log key at most, to judge the memos of the checkpoint's size. */
export const ANCHOR_FETCHES = 50;
/**
 * Transactions fetched per log key at most, newest first, to find its newest anchor of any size,
 * beside `ANCHOR_FETCHES`: a transaction fetched for either is fetched once. Best effort: past it,
 * or on a failed read, `newest` is null for the key and check 7's answer is unchanged.
 */
export const NEWEST_FETCHES = 3;

/** The memo prefix of a records log anchor, version 1: `@stasho/records-log`'s `anchor.ts`. */
export const LOG_ANCHOR_PREFIX = "stasho-log:1:";

/** A tree head as anchored: `root` is the RFC 6962 root at `size` leaves, as lowercase hex. */
export type LogAnchor = { size: number; root: string };

/** What check 7 found. */
export type AnchorCheck = "anchored" | "not-found" | "unreachable" | "mismatch";

/** An anchor as the log key paid for it, with its block's time (unix seconds) when known. */
export type NewestAnchor = { size: number; root: string; blockTime: number | null };

/**
 * What check 7 found, and the sentence that says it, naming the RPC it rests on. `whole` when
 * every log key's walk reached the end of its listing, so no contrary anchor was left unseen.
 * `newest`: the anchor of the largest size among each log key's newest anchor of any size that
 * succeeded and that the key paid for, seen in the same walk; null when none was seen, or when a
 * newer anchor memo of a key could not be judged.
 */
export type AnchorReading = {
  result: AnchorCheck;
  detail: string;
  whole: boolean;
  newest: NewestAnchor | null;
};

/** What `checkAnchor` and `readAnchor` are given. */
export type AnchorQuery = {
  size: number;
  root: string;
  /** The log keys in force at `size` that signed the checkpoint, Ed25519 public keys. */
  logKeys: readonly Uint8Array[];
  rpcUrl: string;
  fetchImpl: typeof fetch;
};

const HEX_HASH = /^[0-9a-f]{64}$/;
const SIGNATURE = /^[1-9A-HJ-NP-Za-km-z]{64,88}$/;
const BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const UNSUPPORTED_VERSION = -32015;
const RPC_TIMEOUT_MS = 30_000;
const MAX_ANSWER_BYTES = 4 * 1024 * 1024;

/**
 * Port of `formatLogAnchor` in `packages/records-log/src/anchor.ts`: the prefix, then
 * `{"size":<n>,"root":"<64 hex>"}` as `JSON.stringify` writes it.
 *
 * Throws:
 *   RangeError on a size that is not a safe non-negative integer, or a root that is not 64
 *   lowercase hex characters.
 */
export function formatLogAnchor(a: LogAnchor): string {
  const { size, root } = a;
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new RangeError(`log anchor: size ${size} is not a safe non-negative integer`);
  }
  if (typeof root !== "string" || !HEX_HASH.test(root)) {
    throw new RangeError("log anchor: root is not 64 lowercase hex characters");
  }
  return `${LOG_ANCHOR_PREFIX}${JSON.stringify({ size, root })}`;
}

/**
 * Port of `parseLogAnchor`: the value when `memo` is exactly what `formatLogAnchor` writes for
 * it, else null. Never throws.
 */
export function parseLogAnchor(memo: string): LogAnchor | null {
  if (typeof memo !== "string" || !memo.startsWith(LOG_ANCHOR_PREFIX)) return null;
  try {
    const value: unknown = JSON.parse(memo.slice(LOG_ANCHOR_PREFIX.length));
    if (typeof value !== "object" || value === null) return null;
    const { size, root } = value as Record<string, unknown>;
    const anchor = { size, root } as LogAnchor;
    return formatLogAnchor(anchor) === memo ? anchor : null;
  } catch {
    return null;
  }
}

/** `bytes` in base58 (Bitcoin's alphabet), the form of a Solana address and signature. */
export function base58(bytes: Uint8Array): string {
  const digits: number[] = [];
  for (const byte of bytes) {
    let carry = byte;
    for (let i = 0; i < digits.length; i++) {
      carry += (digits[i] ?? 0) * 256;
      digits[i] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }
  let out = "1".repeat(leadingZeros(bytes));
  for (let i = digits.length - 1; i >= 0; i--) out += BASE58[digits[i] ?? 0];
  return out;
}

function leadingZeros(bytes: Uint8Array): number {
  const first = bytes.findIndex((byte) => byte !== 0);
  return first === -1 ? bytes.length : first;
}

/** An RPC that did not answer, or answered something that is not what was asked. */
class RpcError extends Error {}

type Json = Record<string, unknown>;
type Rpc = { url: string; fetchImpl: typeof fetch; id: number };
type RpcAnswer = { result: unknown } | { code: number };

function isRecord(value: unknown): value is Json {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function messageOf(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

async function post(rpc: Rpc, method: string, params: unknown[]): Promise<Response> {
  rpc.id += 1;
  try {
    return await rpc.fetchImpl(rpc.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: rpc.id, method, params }),
      signal: AbortSignal.timeout(RPC_TIMEOUT_MS),
      redirect: "error",
    });
  } catch (err) {
    throw new RpcError(`${method} failed: ${messageOf(err)}`);
  }
}

/** One JSON-RPC call: its result, or the code of the JSON-RPC error it answered. */
async function call(rpc: Rpc, method: string, params: unknown[]): Promise<RpcAnswer> {
  const response = await post(rpc, method, params);
  if (!response.ok) throw new RpcError(`${method} answered HTTP ${response.status}`);
  let body: Buffer;
  try {
    body = await readCapped(response, MAX_ANSWER_BYTES);
  } catch (err) {
    throw new RpcError(`${method} answer could not be read: ${messageOf(err)}`);
  }
  let answer: unknown;
  try {
    answer = JSON.parse(body.toString("utf8"));
  } catch {
    throw new RpcError(`${method} answered no JSON`);
  }
  if (!isRecord(answer)) throw new RpcError(`${method} answered no JSON-RPC object`);
  const error = answer["error"];
  if (isRecord(error)) {
    const code = error["code"];
    return { code: typeof code === "number" ? code : Number.NaN };
  }
  if (!("result" in answer)) throw new RpcError(`${method} answered no result`);
  return { result: answer["result"] };
}

type Row = { signature: string; memo: string | null };

function rowOf(row: unknown): Row {
  if (!isRecord(row)) throw new RpcError("an entry of the listing is not an object");
  const { signature, memo } = row;
  if (typeof signature !== "string" || !SIGNATURE.test(signature)) {
    throw new RpcError("an entry of the listing has no signature");
  }
  return { signature, memo: typeof memo === "string" ? memo : null };
}

/** One page of `address`'s transactions, newest first, below `before`. */
async function listPage(rpc: Rpc, address: string, before: string | null): Promise<Row[]> {
  const config = {
    commitment: "finalized",
    limit: ANCHOR_PAGE,
    ...(before === null ? {} : { before }),
  };
  const answer = await call(rpc, "getSignaturesForAddress", [address, config]);
  if ("code" in answer) {
    throw new RpcError(`getSignaturesForAddress answered RPC error ${answer.code}`);
  }
  const rows = answer.result;
  if (!Array.isArray(rows) || rows.length > ANCHOR_PAGE) {
    throw new RpcError(`getSignaturesForAddress answered no list of at most ${ANCHOR_PAGE}`);
  }
  return rows.map(rowOf);
}

type Transaction = { err: unknown; feePayer: string; memos: string[]; blockTime: number | null };

/** The transaction `asked` as answered; throws on any shape that cannot be judged. */
function transactionOf(result: unknown, asked: string): Transaction {
  if (!isRecord(result)) throw new RpcError(`getTransaction ${asked} answered no object`);
  const meta = result["meta"];
  if (!isRecord(meta) || !("err" in meta)) {
    throw new RpcError(`getTransaction ${asked} answered no meta, so its success is unknown`);
  }
  const { keys, instructions } = partsOf(result["transaction"], asked);
  const time = result["blockTime"];
  const blockTime = typeof time === "number" && Number.isSafeInteger(time) ? time : null;
  return {
    err: meta["err"],
    feePayer: feePayerOf(keys[0]),
    memos: memosOf(instructions),
    blockTime,
  };
}

/** The account keys and instructions of the transaction `asked`, held to its signature. */
function partsOf(tx: unknown, asked: string): { keys: unknown[]; instructions: unknown[] } {
  const signatures = isRecord(tx) ? tx["signatures"] : null;
  if (!isRecord(tx) || !Array.isArray(signatures) || signatures[0] !== asked) {
    throw new RpcError(`getTransaction ${asked} answered another transaction`);
  }
  const message = isRecord(tx["message"]) ? tx["message"] : {};
  const keys = message["accountKeys"];
  const instructions = message["instructions"];
  if (!Array.isArray(keys) || !Array.isArray(instructions)) {
    throw new RpcError(`getTransaction ${asked} answered no account keys or instructions`);
  }
  return { keys, instructions };
}

/** Account key 0 when it signed: the fee payer. `""`, never an address, otherwise. */
function feePayerOf(key: unknown): string {
  if (!isRecord(key) || key["signer"] !== true) return "";
  return typeof key["pubkey"] === "string" ? key["pubkey"] : "";
}

/** The texts of the top-level memo instructions. */
function memosOf(instructions: unknown[]): string[] {
  const memos: string[] = [];
  for (const instruction of instructions) {
    if (!isRecord(instruction) || instruction["program"] !== "spl-memo") continue;
    const parsed = instruction["parsed"];
    if (typeof parsed === "string") memos.push(parsed);
  }
  return memos;
}

/** The transaction `signature` as answered; null for a version the tool does not read. */
async function fetchTransaction(rpc: Rpc, signature: string): Promise<Transaction | null> {
  const config = {
    commitment: "finalized",
    encoding: "jsonParsed",
    maxSupportedTransactionVersion: 0,
  };
  const answer = await call(rpc, "getTransaction", [signature, config]);
  if ("code" in answer) {
    if (answer.code === UNSUPPORTED_VERSION) return null;
    throw new RpcError(`getTransaction ${signature} answered RPC error ${answer.code}`);
  }
  if (answer.result === null) {
    throw new RpcError(`the RPC lists transaction ${signature} but does not return it`);
  }
  return transactionOf(answer.result, signature);
}

/** The anchors the memos of `tx` carry, when it succeeded and `address` paid for it. */
function ownAnchors(tx: Transaction | null, address: string): LogAnchor[] {
  if (tx === null || tx.err !== null || tx.feePayer !== address) return [];
  const anchors: LogAnchor[] = [];
  for (const memo of tx.memos) {
    const anchor = parseLogAnchor(memo);
    if (anchor !== null) anchors.push(anchor);
  }
  return anchors;
}

/** One log key's walk: where it asks, what it looks for, and what it has spent and found. */
type Walk = {
  rpc: Rpc;
  origin: string;
  address: string;
  anchor: LogAnchor;
  marker: string;
  fetches: number;
  listed: number;
  /** The newest own transaction found that anchors the size with this file's root. */
  match: string | null;
  /** Each transaction fetched, or the error its fetch threw: none is fetched twice. */
  txs: Map<string, Transaction | null | RpcError>;
  /** The key's newest anchor of any size, once found. */
  newest: NewestAnchor | null;
  /** Whether the newest anchor is still sought: not found, and no newer memo left unjudged. */
  seeking: boolean;
  newestFetches: number;
};

/** Why one key's walk stopped short of a contrary anchor. */
type Stop =
  { kind: "end" } | { kind: "pages" } | { kind: "fetches" } | { kind: "error"; message: string };

/** What one key's walk found; `whole` when the walk reached the end of the key's listing. */
type KeyReading = { result: AnchorCheck; detail: string; whole: boolean };

const RESTS = "the tool cannot check a Solana signature itself.";

function mismatch(walk: Walk, signature: string, other: string): KeyReading {
  const { origin, address, anchor } = walk;
  const detail =
    `the Solana RPC at ${origin} reports transaction ${signature}, which succeeded and was ` +
    `paid for by log key ${address}, anchoring size ${anchor.size} with root ${other}, not ` +
    `this file's root ${anchor.root}: the log showed two histories at that size. This rests ` +
    `on the answer of the RPC at ${origin}: ${RESTS} Look the transaction up on another RPC ` +
    "or explorer.";
  return { result: "mismatch", detail, whole: false };
}

/** Why a walk that stopped before the end of the key's listing stopped. */
function shortOf(walk: Walk, stop: Stop): string {
  switch (stop.kind) {
    case "pages":
      return (
        `it listed ${walk.listed} transactions, ${ANCHOR_PAGES} pages, the most the tool ` + "walks"
      );
    case "fetches":
      return (
        `more than ${ANCHOR_FETCHES} listed transactions carry a memo of size ` +
        `${walk.anchor.size}; the tool fetched ${ANCHOR_FETCHES} and stopped`
      );
    case "error":
      return `the RPC could not be read further: ${stop.message}`;
    case "end":
      return "";
  }
}

function anchored(walk: Walk, match: string, stop: Stop): KeyReading {
  const { origin, address, anchor } = walk;
  const reports =
    `the Solana RPC at ${origin} reports transaction ${match}, which succeeded and was paid ` +
    `for by log key ${address}, anchoring size ${anchor.size} with this file's root. This ` +
    `rests on the answer of the RPC at ${origin}: ${RESTS}`;
  if (stop.kind === "end") {
    const all =
      ` The RPC listed all ${walk.listed} transactions of the key, and none anchors size ` +
      `${anchor.size} with another root.`;
    return { result: "anchored", detail: reports + all, whole: true };
  }
  const short =
    ` The walk of log key ${address} stopped before the end of its history ` +
    `(${shortOf(walk, stop)}), so an anchor of size ${anchor.size} with another root further ` +
    "back is not ruled out.";
  return { result: "anchored", detail: reports + short, whole: false };
}

/** The reading of a key on which no own anchor of the size was found. */
function unfound(walk: Walk, stop: Stop): KeyReading {
  const { origin, address, anchor } = walk;
  if (stop.kind === "error") {
    const detail =
      `the Solana RPC at ${origin} could not be read for log key ${address}: ` + `${stop.message}.`;
    return { result: "unreachable", detail, whole: false };
  }
  if (stop.kind === "end") {
    const detail =
      `the Solana RPC at ${origin} listed all ${walk.listed} transactions of log key ` +
      `${address} it holds, and none is an anchor of size ${anchor.size} that succeeded and ` +
      "that the key paid for. The RPC may not hold the key's older history: name another " +
      "with --solana-rpc.";
    return { result: "not-found", detail, whole: true };
  }
  const detail =
    `the Solana RPC at ${origin} found no anchor of size ${anchor.size} paid for by log key ` +
    `${address} before the walk stopped: ${shortOf(walk, stop)}. The file's anchor, if any, ` +
    "lies further back.";
  return { result: "not-found", detail, whole: false };
}

function ended(walk: Walk, stop: Stop): KeyReading {
  return walk.match === null ? unfound(walk, stop) : anchored(walk, walk.match, stop);
}

/**
 * Judges the memos of the size on one page: a `mismatch` on the first own anchor of the size
 * with another root, `fetches` when the fetch cap stopped the page, else null. An own anchor
 * with this file's root is kept in `walk.match`, and the page goes on.
 */
async function scanPage(walk: Walk, rows: readonly Row[]): Promise<KeyReading | "fetches" | null> {
  for (const row of rows) {
    if (row.memo === null) continue;
    await seekNewest(walk, row.signature, row.memo);
    if (!row.memo.includes(walk.marker)) continue;
    if (walk.fetches >= ANCHOR_FETCHES) return "fetches";
    walk.fetches += 1;
    const anchors = ownAnchors(await transaction(walk, row.signature), walk.address);
    const roots = anchors.filter((a) => a.size === walk.anchor.size).map((a) => a.root);
    const other = roots.find((root) => root !== walk.anchor.root);
    if (other !== undefined) return mismatch(walk, row.signature, other);
    if (roots.length > 0) walk.match ??= row.signature;
  }
  return null;
}

/** The transaction `signature`, fetched once for the walk: a failed fetch throws again. */
async function transaction(walk: Walk, signature: string): Promise<Transaction | null> {
  if (!walk.txs.has(signature)) {
    try {
      walk.txs.set(signature, await fetchTransaction(walk.rpc, signature));
    } catch (err) {
      if (!(err instanceof RpcError)) throw err;
      walk.txs.set(signature, err);
    }
  }
  const held = walk.txs.get(signature);
  if (held instanceof RpcError) throw held;
  return held ?? null;
}

/**
 * Judges a listed memo that names a log anchor, of any size, while the key's newest anchor is
 * sought: the first such transaction that succeeded and that the key paid for is its newest (the
 * listing is newest first). A memo that cannot be judged, by a failed read or the fetch cap, ends
 * the search with none: the newest is not known. Never changes what check 7 finds.
 */
async function seekNewest(walk: Walk, signature: string, memo: string): Promise<void> {
  if (!walk.seeking || !memo.includes(LOG_ANCHOR_PREFIX)) return;
  if (!walk.txs.has(signature)) {
    if (walk.newestFetches >= NEWEST_FETCHES) {
      walk.seeking = false;
      return;
    }
    walk.newestFetches += 1;
  }
  let tx: Transaction | null;
  try {
    tx = await transaction(walk, signature);
  } catch (err) {
    if (!(err instanceof RpcError)) throw err;
    walk.seeking = false;
    return;
  }
  const [first, ...rest] = ownAnchors(tx, walk.address);
  if (first === undefined) return;
  const top = rest.reduce((a, b) => (b.size > a.size ? b : a), first);
  walk.newest = { size: top.size, root: top.root, blockTime: tx?.blockTime ?? null };
  walk.seeking = false;
}

/** One log key's transactions, newest first, to the end of its listing or a cap. */
async function walkKey(walk: Walk): Promise<KeyReading> {
  let before: string | null = null;
  for (let page = 0; page < ANCHOR_PAGES; page++) {
    const rows = await listPage(walk.rpc, walk.address, before);
    walk.listed += rows.length;
    const found = await scanPage(walk, rows);
    if (found === "fetches") return ended(walk, { kind: "fetches" });
    if (found !== null) return found;
    const last = rows.at(-1);
    if (rows.length < ANCHOR_PAGE || last === undefined) return ended(walk, { kind: "end" });
    before = last.signature;
  }
  return ended(walk, { kind: "pages" });
}

async function readKey(
  rpc: Rpc,
  origin: string,
  key: Uint8Array,
  anchor: LogAnchor,
): Promise<AnchorReading> {
  const address = base58(key);
  const marker = `${LOG_ANCHOR_PREFIX}{"size":${anchor.size},`;
  const walk: Walk = {
    rpc,
    origin,
    address,
    anchor,
    marker,
    fetches: 0,
    listed: 0,
    match: null,
    txs: new Map(),
    newest: null,
    seeking: true,
    newestFetches: 0,
  };
  let reading: KeyReading;
  try {
    reading = await walkKey(walk);
  } catch (err) {
    if (!(err instanceof RpcError)) throw err;
    reading = ended(walk, { kind: "error", message: err.message });
  }
  return { ...reading, newest: walk.newest };
}

/** The largest of the anchors, or null when there is none. */
function largest(anchors: readonly (NewestAnchor | null)[]): NewestAnchor | null {
  let top: NewestAnchor | null = null;
  for (const anchor of anchors) {
    if (anchor !== null && (top === null || anchor.size > top.size)) top = anchor;
  }
  return top;
}

/**
 * The reading of all keys, none a mismatch: `anchored` when one key anchored the root, its
 * `whole` only when every key's walk reached the end of its listing, and the detail naming each
 * key that was not walked to the end; else an RPC that failed, then `not-found`.
 */
function combined(readings: readonly AnchorReading[]): AnchorReading {
  const newest = largest(readings.map((r) => r.newest));
  const short = readings.filter((r) => !r.whole && r.result !== "anchored");
  const found = readings.filter((r) => r.result === "anchored");
  if (found.length > 0) {
    const notWalked = short.map((r) => `Not walked to the end: ${r.detail}`);
    const detail = [...found.map((r) => r.detail), ...notWalked].join(" ");
    return { result: "anchored", detail, whole: readings.every((r) => r.whole), newest };
  }
  const result = readings.some((r) => r.result === "unreachable") ? "unreachable" : "not-found";
  const said = readings.length === 0 ? "no log key signed the checkpoint." : "";
  const detail = `check 7 not done: ${said}${readings.map((r) => r.detail).join(" ")}`;
  return { result, detail, whole: false, newest };
}

/**
 * Check 7 with the sentence that says what it found. Walks each log key's transactions newest
 * first, `ANCHOR_PAGE` a page, `ANCHOR_PAGES` pages a key at most, to the end of the key's
 * listing, and fetches the transactions whose listed memo is an anchor of `size`
 * (`ANCHOR_FETCHES` a key at most). Only a transaction that succeeded and that the key paid for
 * counts; a memo paid by any other account is passed over, whatever it says.
 *
 * `mismatch`: any such transaction, on any key, anchors `size` with another root: the log
 * showed two histories, whatever else is found. `anchored`: one carries `root` and none
 * contrary was seen; `whole` is false when a cap or a failed read stopped any key's walk before
 * the end of its listing, so a contrary anchor further back is not ruled out, and the detail
 * names each such key. `unreachable`: the URL is refused (not https, localhost apart), or the
 * RPC failed, answered no JSON or an answer of the wrong shape, or lists a transaction it then
 * does not return, or returns another. `not-found`: the listing ended, or the page or fetch cap
 * was hit; the detail says which. An RPC that lies can turn any answer into `not-found` or
 * `unreachable`, and can invent a transaction: `anchored` rests on the RPC named, never on a
 * signature checked here. Never throws for anything the RPC answers.
 */
export async function readAnchor(a: AnchorQuery): Promise<AnchorReading> {
  const refusal = endpointRefusal(a.rpcUrl, { query: true });
  if (refusal !== null) {
    const detail = `check 7 not done: the Solana RPC URL is refused: ${refusal}.`;
    return { result: "unreachable", detail, whole: false, newest: null };
  }
  const rpc: Rpc = { url: a.rpcUrl, fetchImpl: a.fetchImpl, id: 0 };
  const origin = originOf(a.rpcUrl);
  const anchor = { size: a.size, root: a.root };
  const readings: AnchorReading[] = [];
  for (const key of a.logKeys) {
    const reading = await readKey(rpc, origin, key, anchor);
    readings.push(reading);
    if (reading.result === "mismatch") {
      return { ...reading, newest: largest(readings.map((r) => r.newest)) };
    }
  }
  return combined(readings);
}

/** Walks the log keys' transactions newest first, 1,000 a page, 20 pages a key at most. */
export async function checkAnchor(a: AnchorQuery): Promise<AnchorCheck> {
  return (await readAnchor(a)).result;
}
