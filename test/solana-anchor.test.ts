import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";
import { afterAll, describe, expect, it } from "vitest";
import { parseOwnerExport } from "../src/owner-export.js";
import { verifyOwnerExport } from "../src/owner-export-verify.js";
import { type RunDeps, runRecover } from "../src/run.js";
import {
  ANCHOR_PAGE,
  ANCHOR_PAGES,
  DEFAULT_SOLANA_RPC,
  base58,
  checkAnchor,
  formatLogAnchor,
  readAnchor,
} from "../src/solana-anchor.js";
import { REGISTRY_WALLET } from "./helpers/log-forge.js";

/**
 * Check 7 of an owner's export (spec 2026-12-16-owner-export § 6): a succeeded Solana
 * transaction, paid for by a log key in force at the checkpoint's size, carries the checkpoint's
 * size and root. Every RPC answer is faked; no test touches the network.
 */

const RPC = "https://rpc.invalid";
const LOG_KEY = Uint8Array.from({ length: 32 }, (_, i) => 0x40 + i);
const LOG_ADDRESS = base58(LOG_KEY);
const STRANGER = base58(Uint8Array.from({ length: 32 }, (_, i) => 0x90 + i));
const SIZE = 13;
const ROOT = "ab".repeat(32);
const OTHER_ROOT = "cd".repeat(32);

type Row = { signature: string; memo: string | null; err?: unknown };
type Tx = {
  payer: string;
  signer?: boolean;
  err?: unknown;
  memos: string[];
  /** The signature the answer carries, when it lies about which transaction it is. */
  answers?: string;
  program?: string;
  /** Account keys after the fee payer. */
  others?: Array<{ pubkey: string; signer: boolean }>;
};
type Request = { id: number; method: string; params: unknown[]; init?: RequestInit | undefined };
type Rpc = {
  listing: Map<string, Row[]>;
  txs: Map<string, Tx | null>;
  requests: Request[];
  override?: (method: string, params: unknown[]) => Response | undefined;
};

/** A distinct signature for each `n` below 2^32. */
function signature(n: number): string {
  const bytes = Buffer.alloc(64, 0x5a);
  bytes.writeUInt32BE(n, 1);
  bytes[0] = 0x80;
  return base58(bytes);
}

function memoField(texts: readonly string[]): string {
  return texts.map((t) => `[${Buffer.byteLength(t, "utf8")}] ${t}`).join("; ");
}

function fillers(count: number, from: number): Row[] {
  return Array.from({ length: count }, (_, i) => ({ signature: signature(from + i), memo: null }));
}

function json(value: unknown, status = 200): Response {
  return new Response(JSON.stringify(value), {
    status,
    headers: { "content-type": "application/json" },
  });
}

function txJson(asked: string, tx: Tx) {
  return {
    blockTime: 1_765_000_000,
    slot: 1,
    meta: { err: tx.err ?? null, fee: 5000 },
    transaction: {
      signatures: [tx.answers ?? asked],
      message: {
        accountKeys: [
          { pubkey: tx.payer, signer: tx.signer ?? true, writable: true },
          ...(tx.others ?? []),
          { pubkey: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr", signer: false },
        ],
        instructions: tx.memos.map((parsed) => ({
          parsed,
          program: tx.program ?? "spl-memo",
          programId: "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr",
        })),
      },
    },
  };
}

function listed(rpc: Rpc, id: number, params: unknown[]): Response {
  const [address, config] = params as [string, { limit: number; before?: string }];
  const rows = rpc.listing.get(address) ?? [];
  const start =
    config.before === undefined ? 0 : rows.findIndex((r) => r.signature === config.before) + 1;
  const page = rows.slice(start, start + config.limit).map((r) => ({
    signature: r.signature,
    slot: 1,
    err: r.err ?? null,
    memo: r.memo,
    blockTime: 1_765_000_000,
    confirmationStatus: "finalized",
  }));
  return json({ jsonrpc: "2.0", id, result: page });
}

function rpcFetch(rpc: Rpc): typeof fetch {
  return async (_url, init) => {
    const body = JSON.parse(String(init?.body)) as Request;
    rpc.requests.push({ ...body, init });
    const forced = rpc.override?.(body.method, body.params);
    if (forced !== undefined) return forced;
    if (body.method === "getSignaturesForAddress") return listed(rpc, body.id, body.params);
    const [asked] = body.params as [string];
    const tx = rpc.txs.get(asked);
    const result = tx === undefined || tx === null ? null : txJson(asked, tx);
    return json({ jsonrpc: "2.0", id: body.id, result });
  };
}

function rpcOf(rows: Row[], txs: Record<string, Tx | null> = {}): Rpc {
  return {
    listing: new Map([[LOG_ADDRESS, rows]]),
    txs: new Map(Object.entries(txs)),
    requests: [],
  };
}

function check(rpc: Rpc, over: { size?: number; root?: string; rpcUrl?: string } = {}) {
  return readAnchor({
    size: over.size ?? SIZE,
    root: over.root ?? ROOT,
    logKeys: [LOG_KEY],
    rpcUrl: over.rpcUrl ?? RPC,
    fetchImpl: rpcFetch(rpc),
  });
}

const HONEST = formatLogAnchor({ size: SIZE, root: ROOT });
const ANCHOR_SIG = signature(5000);

/** An anchor row under 30 fillers, with its transaction as `tx` describes. */
function oneAnchor(tx: Partial<Tx>, memo = HONEST): Rpc {
  const rows = [...fillers(30, 0), { signature: ANCHOR_SIG, memo: memoField([memo]) }];
  return rpcOf(rows, { [ANCHOR_SIG]: { payer: LOG_ADDRESS, memos: [memo], ...tx } });
}

describe("base58", () => {
  it.each([
    ["", ""],
    ["61", "2g"],
    ["626262", "a3gV"],
    ["636363", "aPEr"],
    ["73696d706c792061206c6f6e6720737472696e67", "2cFupjhnEsSn59qHXstmK2ffpLv2"],
    ["00eb15231dfceb60925886b67d065299925915aeb172c06647", "1NS17iag9jJgTHD1VXjvLCEnZuQ3rJDE9L"],
    ["516b6fcd0f", "ABnLTmg"],
    ["bf4f89001e670274dd", "3SEo3LWLoPntC"],
    ["572e4794", "3EFU7m"],
    ["ecac89cad93923c02321", "EJDM8drfXA6uyA"],
    ["10c8511e", "Rt5zm"],
    ["00000000000000000000", "1111111111"],
    ["00".repeat(32), "11111111111111111111111111111111"],
  ])("encodes %s as %s", (hex, encoded) => {
    expect(base58(Buffer.from(hex, "hex"))).toBe(encoded);
  });
});

describe("checkAnchor", () => {
  const ANCHORED =
    "is anchored when a succeeded transaction paid by the log key carries stasho-log:1:{size,root}";
  it(ANCHORED, async () => {
    const rpc = oneAnchor({});
    const result = await checkAnchor({
      size: SIZE,
      root: ROOT,
      logKeys: [LOG_KEY],
      rpcUrl: RPC,
      fetchImpl: rpcFetch(rpc),
    });
    expect(result).toBe("anchored");
    expect(HONEST).toBe(`stasho-log:1:{"size":13,"root":"${ROOT}"}`);
    const listing = rpc.requests.find((r) => r.method === "getSignaturesForAddress");
    expect(listing?.params[0]).toBe(LOG_ADDRESS);
    expect(listing?.params[1]).toMatchObject({ limit: ANCHOR_PAGE });
    const fetched = rpc.requests.filter((r) => r.method === "getTransaction");
    expect(fetched.map((r) => r.params[0])).toEqual([ANCHOR_SIG]);
  });

  it("says the anchored answer rests on the RPC it names", async () => {
    const reading = await check(oneAnchor({}), { rpcUrl: "https://rpc.example/key/s3cret?x=1" });
    expect(reading.result).toBe("anchored");
    expect(reading.detail).toContain("https://rpc.example");
    expect(reading.detail).not.toContain("s3cret");
    expect(reading.detail).toContain(ANCHOR_SIG);
    expect(reading.detail).toMatch(/rests on/);
  });

  it("passes over the same memo paid by another account", async () => {
    expect((await check(oneAnchor({ payer: STRANGER }))).result).toBe("not-found");
    expect((await check(oneAnchor({ signer: false }))).result).toBe("not-found");
  });

  it("passes over a memo the log key signed but another account paid for", async () => {
    const others = [{ pubkey: LOG_ADDRESS, signer: true }];
    const cosigned = oneAnchor({ payer: STRANGER, others });
    expect((await check(cosigned)).result).toBe("not-found");
  });

  it("passes over a failed transaction", async () => {
    const failed = oneAnchor({ err: { InstructionError: [0, "Custom"] } });
    expect((await check(failed)).result).toBe("not-found");
  });

  it("is a mismatch when the log key anchored this size with another root", async () => {
    const other = formatLogAnchor({ size: SIZE, root: OTHER_ROOT });
    const reading = await check(oneAnchor({}, other));
    expect(reading.result).toBe("mismatch");
    expect(reading.detail).toContain(OTHER_ROOT);
    const twoInOne = oneAnchor({ memos: [HONEST, other] });
    expect((await check(twoInOne)).result).toBe("mismatch");
  });

  it("is unreachable on an RPC error, and not-found when the pages run out", async () => {
    const errored = oneAnchor({});
    errored.override = () => json({ jsonrpc: "2.0", id: 1, error: { code: -32005, message: "x" } });
    expect((await check(errored)).result).toBe("unreachable");
    const http = oneAnchor({});
    http.override = () => new Response("busy", { status: 503 });
    expect((await check(http)).result).toBe("unreachable");
    const html = oneAnchor({});
    html.override = () => new Response("<html>\u001b[31m", { status: 200 });
    const unparsed = await check(html);
    expect(unparsed.result).toBe("unreachable");
    expect(unparsed.detail).not.toContain("\u001b");
    const thrown = await readAnchor({
      size: SIZE,
      root: ROOT,
      logKeys: [LOG_KEY],
      rpcUrl: RPC,
      fetchImpl: () => {
        throw new Error("network down");
      },
    });
    expect(thrown.result).toBe("unreachable");
    expect(thrown.detail).toContain("network down");

    const ended = rpcOf(fillers(2 * ANCHOR_PAGE + 5, 0));
    const reading = await check(ended);
    expect(reading.result).toBe("not-found");
    expect(reading.detail).toMatch(/listed all 2005 transactions/);
    expect(ended.requests.filter((r) => r.method === "getSignaturesForAddress")).toHaveLength(3);
  });

  it("is not-found at the 20-page cap, and says the cap was hit", async () => {
    const rpc = rpcOf(fillers(ANCHOR_PAGES * ANCHOR_PAGE + 1, 0));
    const reading = await check(rpc);
    expect(reading.result).toBe("not-found");
    expect(reading.detail).toMatch(/the most the tool walks/);
    expect(rpc.requests).toHaveLength(ANCHOR_PAGES);
  });

  it("is unreachable when the RPC lists a transaction it does not return", async () => {
    const rpc = oneAnchor({});
    rpc.txs.set(ANCHOR_SIG, null);
    expect((await check(rpc)).result).toBe("unreachable");
  });

  it("never answers anchored for a transaction answered under another signature", async () => {
    expect((await check(oneAnchor({ answers: signature(9999) }))).result).toBe("unreachable");
  });

  it("never answers anchored for a memo that is not spelled as the log writes it", async () => {
    const spaced = `stasho-log:1:{"size": 13, "root": "${ROOT}"}`;
    expect((await check(oneAnchor({}, spaced))).result).toBe("not-found");
    const otherProgram = oneAnchor({ program: "spl-token" });
    expect((await check(otherProgram)).result).toBe("not-found");
  });

  it("passes over a transaction of a version it does not read (RPC error -32015)", async () => {
    const rpc = oneAnchor({});
    rpc.override = (method) =>
      method === "getTransaction"
        ? json({ jsonrpc: "2.0", id: 2, error: { code: -32015, message: "v" } })
        : undefined;
    expect((await check(rpc)).result).toBe("not-found");
  });

  it("is unreachable on a listing of the wrong shape or over a page long", async () => {
    const shapes: unknown[] = [
      { nope: true },
      [{ memo: null }],
      [{ signature: "not base58!", memo: null }],
      Array.from({ length: ANCHOR_PAGE + 1 }, (_, i) => ({ signature: signature(i), memo: null })),
    ];
    for (const result of shapes) {
      const rpc = rpcOf([]);
      rpc.override = () => json({ jsonrpc: "2.0", id: 1, result });
      expect((await check(rpc)).result).toBe("unreachable");
    }
  });

  it("is unreachable on a transaction without meta", async () => {
    const rpc = oneAnchor({});
    rpc.override = (method) =>
      method === "getTransaction"
        ? json({ jsonrpc: "2.0", id: 2, result: { transaction: {} } })
        : undefined;
    expect((await check(rpc)).result).toBe("unreachable");
  });

  it("refuses an RPC URL that is not https, localhost apart, before any request", async () => {
    const rpc = oneAnchor({});
    expect((await check(rpc, { rpcUrl: "http://rpc.example" })).result).toBe("unreachable");
    expect(rpc.requests).toHaveLength(0);
    expect((await check(rpc, { rpcUrl: "http://localhost:8899" })).result).toBe("anchored");
  });

  it("refuses an RPC URL with a user name, password or fragment; keeps a query", async () => {
    for (const rpcUrl of ["https://u:p@rpc.example", "https://u@rpc.example", "https://r.x/#f"]) {
      const rpc = oneAnchor({});
      const reading = await check(rpc, { rpcUrl });
      expect(reading.result, rpcUrl).toBe("unreachable");
      expect(reading.detail).not.toContain("u:p");
      expect(rpc.requests).toHaveLength(0);
    }
    const rpc = oneAnchor({});
    const keyed = await check(rpc, { rpcUrl: "https://rpc.example/?api-key=k" });
    expect(keyed.result).toBe("anchored");
  });

  it("follows no redirect and times out every request", async () => {
    const rpc = oneAnchor({});
    await check(rpc);
    expect(rpc.requests.length).toBeGreaterThan(1);
    for (const request of rpc.requests) {
      expect(request.init?.redirect).toBe("error");
      expect(request.init?.signal).toBeInstanceOf(AbortSignal);
    }
  });

  it("stops fetching a key's memos of this size after the fetch cap", async () => {
    const rows = Array.from({ length: 60 }, (_, i) => ({
      signature: signature(i),
      memo: memoField([HONEST]),
    }));
    const strangers = rows.map((r) => [r.signature, { payer: STRANGER, memos: [HONEST] }]);
    const txs = Object.fromEntries(strangers);
    const rpc = rpcOf(rows, txs);
    const reading = await check(rpc);
    expect(reading.result).toBe("not-found");
    expect(reading.detail).toMatch(/fetched 50/);
  });

  it("is not-found with no log key, and asks nothing", async () => {
    const rpc = oneAnchor({});
    const reading = await readAnchor({
      size: SIZE,
      root: ROOT,
      logKeys: [],
      rpcUrl: RPC,
      fetchImpl: rpcFetch(rpc),
    });
    expect(reading.result).toBe("not-found");
    expect(rpc.requests).toHaveLength(0);
  });
});

describe("a contrary anchor behind or beside a matching one", () => {
  const OTHER = formatLogAnchor({ size: SIZE, root: OTHER_ROOT });
  const KEY_B = Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i);
  const ADDRESS_B = base58(KEY_B);

  function anchorRow(n: number, memo: string): Row {
    return { signature: signature(n), memo: memoField([memo]) };
  }

  function twoAnchors(newer: string, older: string): Rpc {
    const rows = [anchorRow(1, newer), ...fillers(40, 100), anchorRow(2, older)];
    return rpcOf(rows, {
      [signature(1)]: { payer: LOG_ADDRESS, memos: [newer] },
      [signature(2)]: { payer: LOG_ADDRESS, memos: [older] },
    });
  }

  function twoKeys(rpc: Rpc, keys: readonly Uint8Array[]) {
    const fetchImpl = rpcFetch(rpc);
    return readAnchor({ size: SIZE, root: ROOT, logKeys: keys, rpcUrl: RPC, fetchImpl });
  }

  it("is a mismatch when a newer own anchor matches and an older has another root", async () => {
    const rpc = twoAnchors(HONEST, OTHER);
    const reading = await check(rpc);
    expect(reading.result).toBe("mismatch");
    expect(reading.detail).toContain(signature(2));
    const fetched = rpc.requests.filter((r) => r.method === "getTransaction");
    expect(fetched.map((r) => r.params[0])).toEqual([signature(1), signature(2)]);
  });

  it("is a mismatch when an older own anchor matches and a newer has another root", async () => {
    expect((await check(twoAnchors(OTHER, HONEST))).result).toBe("mismatch");
  });

  it("is a mismatch when one log key anchored this root and another key another", async () => {
    for (const keys of [
      [LOG_KEY, KEY_B],
      [KEY_B, LOG_KEY],
    ]) {
      const rpc = oneAnchor({});
      rpc.listing.set(ADDRESS_B, [anchorRow(7, OTHER)]);
      rpc.txs.set(signature(7), { payer: ADDRESS_B, memos: [OTHER] });
      expect((await twoKeys(rpc, keys)).result).toBe("mismatch");
    }
  });

  it("is anchored and whole when the walk reached the end of every key's history", async () => {
    const reading = await check(oneAnchor({}));
    expect(reading.result).toBe("anchored");
    expect(reading.whole).toBe(true);
    expect(reading.detail).toMatch(/listed all 31 transactions of the key, and none anchors/);
  });

  it("is anchored but not whole when the caps end the walk after a match", async () => {
    const rows = [anchorRow(1, HONEST), ...fillers(ANCHOR_PAGES * ANCHOR_PAGE, 100)];
    const rpc = rpcOf(rows, { [signature(1)]: { payer: LOG_ADDRESS, memos: [HONEST] } });
    const reading = await check(rpc);
    expect(reading.result).toBe("anchored");
    expect(reading.whole).toBe(false);
    expect(reading.detail).toMatch(/stopped before the end of its history/);
    expect(reading.detail).toMatch(/another root further back is not ruled out/);
  });

  it("is anchored but not whole when the RPC fails after a match", async () => {
    const rows = [anchorRow(1, HONEST), ...fillers(ANCHOR_PAGE, 100)];
    const rpc = rpcOf(rows, { [signature(1)]: { payer: LOG_ADDRESS, memos: [HONEST] } });
    rpc.override = (method, params) => {
      const config = params[1] as { before?: string } | undefined;
      const later = method === "getSignaturesForAddress" && config?.before !== undefined;
      return later ? new Response("busy", { status: 503 }) : undefined;
    };
    const reading = await check(rpc);
    expect(reading).toMatchObject({ result: "anchored", whole: false });
    expect(reading.detail).toMatch(/could not be read further: .*HTTP 503/);
  });

  it("names each key that could not be checked beside one that is anchored", async () => {
    const rpc = oneAnchor({});
    rpc.override = (method, params) =>
      method === "getSignaturesForAddress" && params[0] === ADDRESS_B
        ? new Response("busy", { status: 503 })
        : undefined;
    const reading = await twoKeys(rpc, [LOG_KEY, KEY_B]);
    expect(reading).toMatchObject({ result: "anchored", whole: false });
    expect(reading.detail).toContain(`Not walked to the end: the Solana RPC at ${RPC}`);
    expect(reading.detail).toContain(ADDRESS_B);
  });

  it("is anchored and whole when another key simply holds no anchor of the size", async () => {
    const rpc = oneAnchor({});
    rpc.listing.set(ADDRESS_B, fillers(3, 900));
    const reading = await twoKeys(rpc, [KEY_B, LOG_KEY]);
    expect(reading).toMatchObject({ result: "anchored", whole: true });
    expect(reading.detail).not.toContain(ADDRESS_B);
  });
});

describe("check 7 in a run over an owner's export", () => {
  const FIXTURE = new URL("./fixtures/owner-export/whole.ndjson", import.meta.url);
  const ALICE_KEY = Buffer.from("c4".repeat(32), "hex");
  const ALICE = new Wallet(`0x${ALICE_KEY.toString("hex")}`).address;
  const REGISTRY = [
    { address: REGISTRY_WALLET.address.toLowerCase(), from: 0, to: null, reason: null },
  ];
  const SCRATCH = mkdtempSync(join(tmpdir(), "solana-anchor-run-"));
  afterAll(() => {
    rmSync(SCRATCH, { recursive: true, force: true });
  });

  const file = parseOwnerExport(readFileSync(FIXTURE));
  const checkpoint = verifyOwnerExport(file, ALICE, REGISTRY).checkpoint;
  if (checkpoint === null) throw new Error("the fixture's checkpoint is not trusted");
  const fixtureKey = checkpoint.logKeys[0] ?? new Uint8Array();
  const fixtureAddress = base58(fixtureKey);

  function fixtureRpc(root: string): Rpc {
    const memo = formatLogAnchor({ size: checkpoint?.size ?? 0, root });
    const rows = [...fillers(3, 0), { signature: ANCHOR_SIG, memo: memoField([memo]) }];
    return {
      listing: new Map([[fixtureAddress, rows]]),
      txs: new Map([[ANCHOR_SIG, { payer: fixtureAddress, memos: [memo] }]]),
      requests: [],
    };
  }

  let runs = 0;
  async function recover(fetchImpl: typeof fetch, extra: { offline?: boolean } = {}) {
    runs += 1;
    const stderr: string[] = [];
    const deps: RunDeps = {
      fetchImpl,
      stderr: (line) => stderr.push(line),
      now: () => new Date("2026-12-18T12:00:00.000Z"),
      registry: REGISTRY,
    };
    const args = {
      address: ALICE,
      output: join(SCRATCH, `run-${runs}.json`),
      channel: "STASHO_CHANNEL_V1",
      alephApi: "https://api.invalid",
      verbose: false,
      fromExport: fileURLToPath(FIXTURE),
      solanaRpc: RPC,
      ...extra,
    };
    const { exitCode, output } = await runRecover(args, ALICE_KEY, deps);
    const codes = output?.warnings.map((w) => w.code) ?? [];
    return { exitCode, output, codes, stderr };
  }

  it("makes complete false on a mismatch only; the others warn ANCHOR_UNCHECKED", async () => {
    const anchored = await recover(rpcFetch(fixtureRpc(checkpoint.root)));
    expect(anchored.exitCode).toBe(0);
    expect(anchored.output?.complete).toBe(true);
    expect(anchored.codes.filter((c) => c.startsWith("ANCHOR_"))).toEqual([]);
    expect(anchored.stderr.join("\n")).toContain("rests on");

    const mismatch = await recover(rpcFetch(fixtureRpc(OTHER_ROOT)));
    expect(mismatch.exitCode).toBe(3);
    expect(mismatch.output?.complete).toBe(false);
    expect(mismatch.codes).toContain("ANCHOR_MISMATCH");

    const empty: Rpc = { listing: new Map(), txs: new Map(), requests: [] };
    const notFound = await recover(rpcFetch(empty));
    expect(notFound.exitCode).toBe(0);
    expect(notFound.output?.complete).toBe(true);
    expect(notFound.codes).toContain("ANCHOR_UNCHECKED");

    const down = await recover(() => Promise.reject(new Error("offline network")));
    expect(down.exitCode).toBe(0);
    expect(down.output?.complete).toBe(true);
    const warning = down.output?.warnings.find((w) => w.code === "ANCHOR_UNCHECKED");
    expect(warning?.detail).toContain(RPC);
  });

  it("warns ANCHOR_PARTLY_CHECKED, no failure, when the walk stops after the anchor", async () => {
    const rpc = fixtureRpc(checkpoint.root);
    const rows = rpc.listing.get(fixtureAddress) ?? [];
    rpc.listing.set(fixtureAddress, [...rows, ...fillers(ANCHOR_PAGES * ANCHOR_PAGE, 50_000)]);
    const run = await recover(rpcFetch(rpc));
    expect(run.exitCode).toBe(0);
    expect(run.output?.complete).toBe(true);
    expect(run.codes.filter((c) => c.startsWith("ANCHOR_"))).toEqual(["ANCHOR_PARTLY_CHECKED"]);
  });

  it("makes no request with --offline", async () => {
    const requests: unknown[] = [];
    const counting: typeof fetch = (input) => {
      requests.push(input);
      return Promise.reject(new Error("no request expected"));
    };
    const { exitCode, output } = await recover(counting, { offline: true });
    expect(requests).toEqual([]);
    expect(exitCode).toBe(0);
    const warning = output?.warnings.find((w) => w.code === "ANCHOR_UNCHECKED");
    expect(warning?.detail).toContain("--offline");
  });

  it("asks the public RPC when none is named", () => {
    expect(DEFAULT_SOLANA_RPC).toBe("https://api.mainnet-beta.solana.com");
  });
});

describe("the newest anchor a log key paid for", () => {
  const NEWER_ROOT = "ef".repeat(32);

  it("names the newest anchor a log key paid for, of any size", async () => {
    const strangers = formatLogAnchor({ size: 900, root: OTHER_ROOT });
    const own = formatLogAnchor({ size: 500, root: NEWER_ROOT });
    const rows = [
      { signature: signature(1), memo: memoField([strangers]) },
      ...fillers(5, 100),
      { signature: signature(2), memo: memoField([own]) },
      ...fillers(5, 200),
      { signature: ANCHOR_SIG, memo: memoField([HONEST]) },
    ];
    const rpc = rpcOf(rows, {
      [signature(1)]: { payer: STRANGER, memos: [strangers] },
      [signature(2)]: { payer: LOG_ADDRESS, memos: [own] },
      [ANCHOR_SIG]: { payer: LOG_ADDRESS, memos: [HONEST] },
    });
    const reading = await check(rpc);
    expect(reading.result).toBe("anchored");
    expect(reading.newest).toEqual({ size: 500, root: NEWER_ROOT, blockTime: 1_765_000_000 });
    const fetched = rpc.requests.filter((r) => r.method === "getTransaction");
    expect(fetched.map((r) => r.params[0])).toEqual([signature(1), signature(2), ANCHOR_SIG]);
  });

  it("is the anchor of the asked size when that is the newest, fetched once", async () => {
    const rpc = oneAnchor({});
    const reading = await check(rpc);
    expect(reading.newest).toEqual({ size: SIZE, root: ROOT, blockTime: 1_765_000_000 });
    expect(rpc.requests.filter((r) => r.method === "getTransaction")).toHaveLength(1);
  });

  it("names none when no log key paid for an anchor", async () => {
    expect((await check(oneAnchor({ payer: STRANGER }))).newest).toBeNull();
    expect(
      (await check(oneAnchor({ err: { InstructionError: [0, "Custom"] } }))).newest,
    ).toBeNull();
    expect((await check(rpcOf(fillers(10, 0)))).newest).toBeNull();
  });

  it("names the larger of the newest anchors of two log keys", async () => {
    const keyB = Uint8Array.from({ length: 32 }, (_, i) => 0x10 + i);
    const addressB = base58(keyB);
    const later = formatLogAnchor({ size: 700, root: NEWER_ROOT });
    const rpc = oneAnchor({});
    rpc.listing.set(addressB, [{ signature: signature(7), memo: memoField([later]) }]);
    rpc.txs.set(signature(7), { payer: addressB, memos: [later] });
    const fetchImpl = rpcFetch(rpc);
    const query = { size: SIZE, root: ROOT, rpcUrl: RPC, fetchImpl };
    const reading = await readAnchor({ ...query, logKeys: [LOG_KEY, keyB] });
    expect(reading.result).toBe("anchored");
    expect(reading.newest?.size).toBe(700);
  });

  it("keeps check 7's answer and names none when a newer anchor cannot be read", async () => {
    const newer = formatLogAnchor({ size: 40, root: NEWER_ROOT });
    const rows = [
      { signature: signature(1), memo: memoField([newer]) },
      { signature: ANCHOR_SIG, memo: memoField([HONEST]) },
    ];
    const rpc = rpcOf(rows, {
      [signature(1)]: null,
      [ANCHOR_SIG]: { payer: LOG_ADDRESS, memos: [HONEST] },
    });
    const reading = await check(rpc);
    expect(reading.result).toBe("anchored");
    expect(reading.newest).toBeNull();
  });

  it("reads at most three transactions a key for the newest anchor, newest first", async () => {
    const own = formatLogAnchor({ size: 500, root: NEWER_ROOT });
    const behind = (strangers: number) => {
      const memos = Array.from({ length: strangers }, (_, i) =>
        formatLogAnchor({ size: 900 + i, root: OTHER_ROOT }),
      );
      const rows = [
        ...memos.map((memo, i) => ({ signature: signature(10 + i), memo: memoField([memo]) })),
        { signature: signature(2), memo: memoField([own]) },
        { signature: ANCHOR_SIG, memo: memoField([HONEST]) },
      ];
      const txs: Record<string, Tx> = {
        [signature(2)]: { payer: LOG_ADDRESS, memos: [own] },
        [ANCHOR_SIG]: { payer: LOG_ADDRESS, memos: [HONEST] },
      };
      memos.forEach((memo, i) => {
        txs[signature(10 + i)] = { payer: STRANGER, memos: [memo] };
      });
      return rpcOf(rows, txs);
    };
    expect((await check(behind(2))).newest?.size).toBe(500);
    const capped = await check(behind(3));
    expect(capped.result).toBe("anchored");
    expect(capped.newest).toBeNull();
  });
});
