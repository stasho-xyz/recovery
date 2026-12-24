import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";
import { Wallet } from "ethers";
import { ANCHOR_PUBLISH_GRACE_MS } from "../src/log-anchor.js";
import { type LogCheck, MAX_LOG_SIZE, checkAgainstLog } from "../src/log-check.js";
import { REQUESTS_PER_SECOND } from "../src/log-fetch.js";
import { leafHash } from "../src/log-proof.js";
import { rootFolder } from "../src/log-tiles.js";
import type { NewestAnchor } from "../src/solana-anchor.js";
import type { RegistryKey } from "../src/log-proof.js";
import { type OwnerExportFile, parseOwnerExport } from "../src/owner-export.js";
import { keyStateAt } from "../src/owner-export-keys.js";
import {
  type ForgedLog,
  LOG_SEED,
  MIRROR,
  type MirrorFault,
  REGISTRY_WALLET,
  type Slot,
  bundleBytes,
  eraseByHashSlot,
  fakeMirror,
  forgeLog,
  keySlot,
  linesOf,
  logKeyOf,
  padSlot,
  signedNote,
  slotsOf,
} from "./helpers/log-forge.js";

/**
 * The check of an owner's export against the public log (spec 2026-12-19 § 4.1), over a fake
 * mirror of a forged log of 313 entries: a full bundle and a partial one, the owner's entries at
 * 4 to 6, 157 and 158, and 309 to 312, the key records at 1 to 3, and another owner's between.
 * The file's checkpoint is the 313-entry log's; a log that has grown since serves more entries
 * and a checkpoint of its own.
 */

const whole = readFileSync(
  new URL("./fixtures/owner-export/whole.ndjson", import.meta.url),
  "utf8",
);
const OWNER: string = linesOf(whole)[0].owner;
/** The owner as the caller may spell it: the check holds addresses in any case. */
const OWNER_GIVEN = `0x${OWNER.slice(2).toUpperCase()}`;
const OTHER = `0x${"b7".repeat(20)}`;
const ORIGIN = new URL(MIRROR).origin;
const DEPLOYMENT_EXPORT: string = linesOf(whole).find(
  (line) => line.kind === "export" && line.class === "deployment",
).envelope.item_hash;
const ERASED_BY_HASH = slotsOf(whole).slots[4]?.entry["hash"] as string;
const DEPLOYMENTS: Record<string, string> = {
  [DEPLOYMENT_EXPORT]: OWNER,
  [ERASED_BY_HASH]: OWNER,
  ["cd".repeat(32)]: OTHER,
};
const START_STATE = "start-state.json";
/** The fixture's registry key, open: what the file's key chain is held to. */
const TRUSTED: readonly RegistryKey[] = [
  { address: REGISTRY_WALLET.address.toLowerCase(), from: 0, to: null, reason: null },
];
const NEXT_LOG_SEED = Buffer.alloc(32, 0x5e);
/** The partial bundle's path in the 313-entry log. */
const PARTIAL = "tile/entries/001.p/57";

const sha256 = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function startState(deployments: Record<string, string>): Buffer {
  const state = { permissions: {}, hashes: [], lines: [], locked: [], deployments };
  return Buffer.from(JSON.stringify(state), "utf8");
}

type ForgeOpts = {
  pads?: number;
  padBytes?: number;
  /** Pads of the owner's, at the start of the pads: in the log, not in the file. */
  ownerPads?: number;
  /** Positions whose line the file leaves out. */
  leaveOut?: number[];
  deployments?: Record<string, string>;
  /** Entries only the log holds, after the last of the owner's. */
  extra?: Slot[];
  override?: { pos: number; fields: Record<string, unknown> };
  /** Entries the log took after the file's checkpoint: the log has grown since the file. */
  above?: Slot[];
  /** The log key that signs the file's checkpoint, the fixture's by default. */
  seed?: Buffer;
};

type Forged = {
  file: OwnerExportFile;
  /** The log the file was cut from, at the file's checkpoint. */
  log: ForgedLog;
  /** The log with the entries above the file's checkpoint. */
  grown: ForgedLog;
  start: Buffer;
  genesisStart: string;
  /** The bodies of the key records above the file's checkpoint, by item hash. */
  bodies: Map<string, string>;
};

/** The fixture's entries with pads of another owner's between them, as the header describes. */
function slotsOf313(o: ForgeOpts): Slot[] {
  const { slots } = slotsOf(whole);
  const pads = o.pads ?? 300;
  const half = Math.floor(pads / 2);
  const pad = (from: number, n: number) =>
    Array.from({ length: n }, (_, i) => {
      const owner = from + i < (o.ownerPads ?? 0) ? OWNER : OTHER;
      return padSlot(owner, from + i, o.padBytes ?? 0);
    });
  const [head, tail] = [slots.slice(0, 7), slots.slice(7)];
  const [middle, end] = [tail.slice(0, 2), tail.slice(2)];
  return [
    ...head,
    ...pad(0, half),
    ...middle,
    ...pad(half, pads - half),
    ...end,
    ...(o.extra ?? []),
  ];
}

function forge(o: ForgeOpts = {}): Forged {
  const start = startState(o.deployments ?? DEPLOYMENTS);
  const genesisStart = sha256(start);
  const slots = slotsOf313(o);
  (slots[0] as Slot).entry["start"] = genesisStart;
  for (const pos of o.leaveOut ?? []) (slots[pos] as Slot).kind = "log";
  if (o.override !== undefined) (slots[o.override.pos] as Slot).override = o.override.fields;
  const log = forgeLog(whole, slots, o.seed === undefined ? {} : { seed: o.seed });
  const above = o.above ?? [];
  const grown = above.length === 0 ? log : forgeLog(whole, [...slots, ...above]);
  const bodies = new Map<string, string>();
  for (const slot of above) {
    const msg = slot.entry["msg"] as { item_hash: string } | undefined;
    const body = slot.extra["body"];
    if (msg !== undefined && typeof body === "string") bodies.set(msg.item_hash, body);
  }
  const file = parseOwnerExport(Buffer.from(log.text, "utf8"));
  return { file, log, grown, start, genesisStart, bodies };
}

/** `n` entries of another owner's, numbered from `from`. */
function pads(n: number, from = 1000, owner = OTHER): Slot[] {
  return Array.from({ length: n }, (_, i) => padSlot(owner, from + i));
}

type CheckOpts = {
  faults?: Record<string, MirrorFault>;
  start?: Buffer;
  /** The log the mirror serves, the grown one's by default. */
  served?: ForgedLog;
  /** The log's checkpoint, the served log's signed with `headSeed` by default. */
  head?: string;
  headSeed?: Buffer;
  checkpoint?: { size: number; root: string };
  genesisStart?: string;
  logUrl?: string;
  timeoutMs?: number;
  limitMs?: number;
  anchor?: NewestAnchor;
  /** The clock and the pacing's sleep; by default the clock is `Date.now` and sleep returns. */
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Awaited before each request is answered: what the check holds then can be measured. */
  spy?: (url: string) => Promise<void>;
};

async function check(f: Forged, o: CheckOpts = {}) {
  const served = o.served ?? f.grown;
  const head = o.head ?? signedNote(served.size, served.root, o.headSeed ?? LOG_SEED);
  const mirrored = { entries: served.entries, start: o.start ?? f.start, head, bodies: f.bodies };
  const mirror = fakeMirror(mirrored, o.faults);
  const fetchImpl: typeof fetch = async (input, init) => {
    await o.spy?.(String(input));
    return mirror.fetchImpl(input, init);
  };
  const result = await checkAgainstLog({
    file: f.file,
    address: OWNER_GIVEN,
    checkpoint: o.checkpoint ?? { size: f.log.size, root: f.log.root },
    genesisStart: o.genesisStart ?? f.genesisStart,
    keys: keyStateAt(f.file, TRUSTED, f.log.size, () => undefined),
    anchor: o.anchor ?? null,
    logUrl: o.logUrl ?? MIRROR,
    fetchImpl,
    sleep: o.sleep ?? (async () => undefined),
    ...(o.now === undefined ? {} : { now: o.now }),
    ...(o.timeoutMs === undefined ? {} : { timeoutMs: o.timeoutMs }),
    ...(o.limitMs === undefined ? {} : { limitMs: o.limitMs }),
  });
  return { result, mirror };
}

/** What a `LOG_MISMATCH` of the file's checkpoint says the owner can do. */
const NEXT_STEP = /Check the address given to --log, or run with --offline to leave the log and/;
/** What a `LOG_MISMATCH` of the log served against its own anchor says the owner can do. */
const ANCHOR_NEXT_STEP =
  "Run the check again later, or name another Solana RPC with --solana-rpc if this one may be " +
  "wrong; --offline leaves the log and the anchor unchecked.";

function failed(result: LogCheck) {
  if (result.result !== "failed") throw new Error(`expected failed, got ${JSON.stringify(result)}`);
  return result.warnings;
}

describe("checkAgainstLog", () => {
  it("is checked when the file holds every entry of the owner's and every key record", async () => {
    const f = forge();
    const { result, mirror } = await check(f);
    const served = [
      Buffer.byteLength(signedNote(f.log.size, f.log.root)),
      bundleBytes(f.log.entries.slice(0, 256)).length,
      bundleBytes(f.log.entries.slice(256)).length,
      f.start.length,
    ];
    const fetched = { requests: 4, bytes: served.reduce((sum, n) => sum + n, 0) };
    const checked = {
      result: "checked",
      origin: ORIGIN,
      size: 313,
      head: 313,
      lastEntry: 312,
      anchor: "none",
      fetched,
    };
    expect(result).toEqual(checked);
    const paths = mirror.requests.map((r) => r.url.slice(MIRROR.length + 1));
    expect(paths).toEqual(["checkpoint", "tile/entries/000", PARTIAL, START_STATE]);
  });

  it("counts what it fetched: none when refused, one request and no bytes on a 503", async () => {
    const refused = await check(forge(), { logUrl: "http://log.example/records-log" });
    expect(refused.result.fetched).toEqual({ requests: 0, bytes: 0 });
    const down = await check(forge(), { faults: { checkpoint: { status: 503 } } });
    expect(down.result).toMatchObject({ result: "unchecked", fetched: { requests: 1, bytes: 0 } });
  });

  it("is checked on a log of whole bundles, with no partial asked for", async () => {
    const { result, mirror } = await check(forge({ pads: 499 }));
    expect(result).toMatchObject({ result: "checked", size: 512 });
    expect(mirror.requests.map((r) => r.url.slice(MIRROR.length + 1))).toEqual([
      "checkpoint",
      "tile/entries/000",
      "tile/entries/001",
      START_STATE,
    ]);
  });

  it("names the positions the file lacks, at the end and in the middle", async () => {
    const warnings = failed((await check(forge({ leaveOut: [5, 158, 312] }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING"]);
    expect(warnings[0]?.detail).toContain("5, 158, 312");
    expect(warnings[0]?.detail).toContain(ORIGIN);
  });

  it("counts an entry the file holds with other bytes as one it lacks", async () => {
    const file = forge();
    const served = forge({ override: { pos: 312, fields: { at: 1_764_000_090_000 } } }).log;
    const checkpoint = { size: served.size, root: served.root };
    const warnings = failed((await check(file, { served, checkpoint })).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING"]);
    expect(warnings[0]?.detail).toMatch(/: 312\b/);
  });

  it("lists the first 20 positions the file lacks and counts the rest", async () => {
    const warnings = failed((await check(forge({ ownerPads: 25 }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING"]);
    const listed = Array.from({ length: 20 }, (_, i) => i + 7).join(", ");
    expect(warnings[0]?.detail).toContain(`${listed}, and 5 more`);
  });

  it("reports a key record the file lacks", async () => {
    const warnings = failed((await check(forge({ leaveOut: [2] }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING"]);
    expect(warnings[0]?.detail).toMatch(/: 2\b/);
  });

  it("is a mismatch when the log's entries fold to another root", async () => {
    const file = forge({ leaveOut: [158] });
    const served = forge({ override: { pos: 100, fields: { at: 1 } } }).log;
    const warnings = failed((await check(file, { served })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(warnings[0]?.detail).toContain(ORIGIN);
    expect(warnings[0]?.detail).toMatch(NEXT_STEP);
  });

  it.each([
    ["fewer", (entries: Buffer[]) => entries.slice(256, 312)],
    ["more", (entries: Buffer[]) => [...entries.slice(256), entries[7] as Buffer]],
  ])("is a mismatch when the log serves %s entries than the size", async (_, bundle) => {
    const f = forge();
    const faults = { [PARTIAL]: { bytes: bundleBytes(bundle(f.log.entries)) } };
    const warnings = failed((await check(f, { faults })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
  });

  it("reports a deployment of the owner's from before the log that the file lacks", async () => {
    const lacking = "ee".repeat(32);
    const erasedByOther = "dd".repeat(32);
    const deployments = { ...DEPLOYMENTS, [lacking]: OWNER, [erasedByOther]: OWNER };
    const extra = [{ ...eraseByHashSlot(OTHER, erasedByOther), kind: "log" as const }];
    const warnings = failed((await check(forge({ deployments, extra }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_RECORD_MISSING"]);
    expect(warnings[0]?.detail).toContain(lacking);
    expect(warnings[0]?.detail).toContain(erasedByOther);
    expect(warnings[0]?.detail).not.toContain(DEPLOYMENT_EXPORT);
  });

  it("passes a deployment an erase-by-hash entry of the owner's names", async () => {
    const { result } = await check(forge({ deployments: { [ERASED_BY_HASH]: OWNER } }));
    expect(result.result).toBe("checked");
  });

  it("reads a log that holds reminder choices, the owner's and another wallet's", async () => {
    const choice = (owner: string, i: number, kind: Slot["kind"]): Slot => {
      const slot = padSlot(owner, i);
      return { ...slot, kind, entry: { ...slot.entry, class: "export-reminder" } };
    };
    const extra = [choice(OWNER, 1000, "entry"), choice(OTHER, 1001, "log")];
    const { result } = await check(forge({ extra }));
    expect(result).toMatchObject({ result: "checked", size: 315, lastEntry: 313 });
  });

  it("refuses a start state whose hash is not the one genesis commits to", async () => {
    const start = startState({ ...DEPLOYMENTS, ["ff".repeat(32)]: OTHER });
    const warnings = failed((await check(forge(), { start })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(warnings[0]?.detail).toContain(START_STATE);
  });

  it("reports what the file lacks, and that the start state was not read", async () => {
    const faults = { [START_STATE]: { status: 503 } };
    const warnings = failed((await check(forge({ leaveOut: [158] }), { faults })).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING", "LOG_UNCHECKED"]);
    expect(warnings[1]?.detail).toContain(START_STATE);
  });

  const otherOrigin = (f: Forged) => {
    const note = signedNote(f.log.size, f.log.root).replaceAll("stasho.xyz/", "example.org/");
    return { checkpoint: { bytes: new Uint8Array(Buffer.from(note, "utf8")) } };
  };
  const notParsing = (f: Forged) => {
    const entries = f.log.entries.slice(256);
    entries[10] = Buffer.from("not an entry", "utf8");
    return { [PARTIAL]: { bytes: bundleBytes(entries) } };
  };
  const hostile: [string, (f: Forged) => Record<string, MirrorFault>][] = [
    ["a 500", () => ({ [PARTIAL]: { status: 500 } })],
    ["a 404", () => ({ "tile/entries/000": { status: 404 } })],
    ["a body that is not a bundle", () => ({ "tile/entries/000": { bytes: Uint8Array.of(1) } })],
    ["an entry that does not parse", notParsing],
    ["a redirect", () => ({ "tile/entries/000": "redirect" })],
    ["no answer within the limit", () => ({ [PARTIAL]: "stall" })],
    ["a start state that does not answer", () => ({ [START_STATE]: { status: 500 } })],
    ["no checkpoint of the log", () => ({ checkpoint: { status: 404 } })],
    [
      "a checkpoint that does not parse",
      () => ({ checkpoint: { bytes: new Uint8Array(Buffer.from("x\n")) } }),
    ],
    ["a checkpoint of another origin", otherOrigin],
    ["a checkpoint that does not end", () => ({ checkpoint: "stall" })],
    ["a start state that does not end", () => ({ [START_STATE]: "stall" })],
  ];
  it.each(hostile)("is unchecked on %s", async (_, faultsOf) => {
    const f = forge();
    const { result } = await check(f, { faults: faultsOf(f), timeoutMs: 50 });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toContain(ORIGIN);
  });

  it("is unchecked on a start state that does not parse, though its hash holds", async () => {
    const start = Buffer.from('{"deployments":[]}', "utf8");
    const f = { ...forge(), start, genesisStart: sha256(start) };
    const { result } = await check(f);
    expect(result.result).toBe("unchecked");
  });

  it("refuses a size above the cap without a request", async () => {
    const f = forge();
    const checkpoint = { size: MAX_LOG_SIZE + 1, root: f.log.root };
    const { result, mirror } = await check(f, { checkpoint });
    expect(result.result).toBe("unchecked");
    expect(mirror.requests).toEqual([]);
  });

  it("refuses a log address that is not https, without a request", async () => {
    const { result, mirror } = await check(forge(), { logUrl: "http://log.example/records-log" });
    expect(result.result).toBe("unchecked");
    expect(mirror.requests).toEqual([]);
  });

  it("asks only the log's origin, with no header of the owner's", async () => {
    const { result, mirror } = await check(forge());
    expect(result.result).toBe("checked");
    expect(mirror.requests).toHaveLength(4);
    for (const { url, init } of mirror.requests) {
      expect(url.startsWith(`${MIRROR}/`)).toBe(true);
      expect(url.toLowerCase()).not.toContain(OWNER.slice(2));
      expect(Object.keys(init ?? {}).sort()).toEqual(["redirect", "signal"]);
      expect(init?.redirect).toBe("error");
    }
  });

  it("fetches four bundles at a time and no more", async () => {
    const { result, mirror } = await check(forge({ pads: 1300 }));
    expect(result).toMatchObject({ result: "checked", size: 1313 });
    expect(mirror.maxInFlight()).toBe(4);
  });

  it("keeps no entry bytes of another owner", async () => {
    setFlagsFromString("--expose-gc");
    const collect = runInNewContext("gc") as () => void;
    const held = async () => {
      collect();
      await new Promise((resolve) => setTimeout(resolve, 20));
      collect();
      const usage = process.memoryUsage();
      return usage.heapUsed + usage.arrayBuffers;
    };
    const f = forge({ pads: 600, padBytes: 60_000 });
    const served = f.log.entries.reduce((sum, entry) => sum + entry.length, 0);
    expect(served).toBeGreaterThan(36_000_000);
    let retained = Number.POSITIVE_INFINITY;
    const before = await held();
    const spy = async (url: string) => {
      if (url.endsWith(START_STATE)) retained = (await held()) - before;
    };
    const { result } = await check(f, { spy });
    expect(result.result).toBe("checked");
    expect(retained).toBeLessThan(4_000_000);
  });
});

describe("checkAgainstLog, to the log's own checkpoint", () => {
  const paths = (requests: { url: string }[]) =>
    requests.map((r) => r.url.slice(MIRROR.length + 1));
  const rotation = () => [
    keySlot(REGISTRY_WALLET, { role: "log", key: logKeyOf(NEXT_LOG_SEED), action: "add" }),
    keySlot(REGISTRY_WALLET, { role: "log", key: logKeyOf(LOG_SEED), action: "retire" }),
  ];

  it("reads the log to its own checkpoint and holds both roots", async () => {
    const f = forge({ above: pads(300) });
    const { result, mirror } = await check(f);
    const checked = {
      result: "checked",
      origin: ORIGIN,
      size: 313,
      head: 613,
      lastEntry: 312,
      anchor: "none",
      fetched: { requests: 5, bytes: expect.any(Number) },
    };
    expect(result).toEqual(checked);
    expect(paths(mirror.requests)).toEqual([
      "checkpoint",
      "tile/entries/000",
      "tile/entries/001",
      "tile/entries/002.p/101",
      START_STATE,
    ]);
    const otherHead = signedNote(613, "ab".repeat(32));
    const atM = failed((await check(f, { head: otherHead })).result);
    expect(atM.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(atM[0]?.detail).toContain("613");
    const served = forge({ above: pads(300), override: { pos: 100, fields: { at: 1 } } }).grown;
    const atN = failed((await check(f, { served })).result);
    expect(atN.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(atN[0]?.detail).toContain("313");
  });

  it("is checked when the log has grown and holds nothing new of the owner's", async () => {
    const { result, mirror } = await check(forge({ above: pads(87) }));
    expect(result).toMatchObject({ result: "checked", size: 313, head: 400 });
    expect(paths(mirror.requests)).toContain("tile/entries/001.p/144");
  });

  it("reports entries of the owner's above the file's checkpoint", async () => {
    const newer = [padSlot(OWNER, 2000), padSlot(OWNER, 2001)];
    const above = [...pads(100), newer[0] as Slot, ...pads(200), newer[1] as Slot];
    const warnings = failed((await check(forge({ above, leaveOut: [158] }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING", "EXPORT_BEHIND_LOG"]);
    const behind = warnings[1]?.detail ?? "";
    expect(behind).toContain("2 entries");
    expect(behind).toContain("413, 614");
    expect(behind).toContain(new Date(1_764_000_072_001).toISOString());
    expect(behind).toContain(ORIGIN);
  });

  it("is unchecked when the log served is shorter than the file's checkpoint", async () => {
    const served = forge({ pads: 100 }).log;
    const { result, mirror } = await check(forge(), { served });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toMatch(/113\b.*313\b/);
    expect(paths(mirror.requests)).toEqual(["checkpoint"]);
  });

  it("follows a log key rotated between the two checkpoints, read with its body", async () => {
    const f = forge({ above: [...pads(100), ...rotation(), ...pads(200)] });
    const { result, mirror } = await check(f, { headSeed: NEXT_LOG_SEED });
    expect(result).toMatchObject({ result: "checked", size: 313, head: 615 });
    const asked = paths(mirror.requests).filter((path) => path.startsWith("body/"));
    expect(asked).toEqual([...f.bodies.keys()].map((hash) => `body/${hash}`));
    expect(asked).toHaveLength(2);
    const byOldKey = failed((await check(f)).result);
    expect(byOldKey.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
  });

  it("is unchecked when a key record's body cannot be read or is not its own", async () => {
    const f = forge({ above: [...pads(10), ...rotation()] });
    const [hash] = [...f.bodies.keys()];
    const other = { bytes: new Uint8Array(Buffer.from("{}", "utf8")) };
    for (const fault of [{ status: 404 }, other, "stall" as const]) {
      const faults = { [`body/${hash}`]: fault };
      const { result } = await check(f, { headSeed: NEXT_LOG_SEED, faults, timeoutMs: 50 });
      expect(result.result).toBe("unchecked");
    }
  });

  it("is unchecked past 64 key records above the file's checkpoint", async () => {
    const adds = Array.from({ length: 65 }, (_, i) => {
      const key = `0x${(i + 1).toString(16).padStart(40, "0")}`;
      return keySlot(REGISTRY_WALLET, { role: "delegate", key, action: "add" });
    });
    const { result, mirror } = await check(forge({ above: adds }));
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toContain("64");
    expect(paths(mirror.requests).some((path) => path.startsWith("body/"))).toBe(false);
  });

  it("is a mismatch when the log's checkpoint is not signed by its log key", async () => {
    const f = forge({ above: [...pads(9), padSlot(OWNER, 2000)] });
    const warnings = failed((await check(f, { headSeed: NEXT_LOG_SEED })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(warnings[0]?.detail).toContain("323");
    const stranger = new Wallet(`0x${"c9".repeat(32)}`);
    const unsigned = keySlot(stranger, {
      role: "log",
      key: logKeyOf(NEXT_LOG_SEED),
      action: "add",
    });
    const g = forge({ above: [...pads(10), unsigned] });
    const refused = failed((await check(g, { headSeed: NEXT_LOG_SEED })).result);
    expect(refused.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(refused[0]?.detail).toContain("key record 323");
  });
});

/** The root of the first `size` entries of `log`. */
function rootAt(log: ForgedLog, size: number): string {
  const folder = rootFolder();
  for (const entry of log.entries.slice(0, size)) folder.add(leafHash(entry));
  return folder.root();
}

describe("checkAgainstLog, held to the newest anchor", () => {
  const ANCHORED_AT = 1_765_000_000;
  const clockAt = (ms: number) => () => ANCHORED_AT * 1000 + ms;

  it("holds the anchor's root within the log served", async () => {
    const f = forge({ above: pads(300) });
    const anchor = { size: 500, root: rootAt(f.grown, 500), blockTime: ANCHORED_AT };
    const { result } = await check(f, { anchor });
    expect(result).toMatchObject({ result: "checked", head: 613, anchor: "read" });
    const atFile = { size: 313, root: f.log.root, blockTime: ANCHORED_AT };
    expect((await check(f, { anchor: atFile })).result).toMatchObject({ result: "checked" });
    const other = { ...anchor, root: "ab".repeat(32) };
    const warnings = failed((await check(f, { anchor: other })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(warnings[0]?.detail).toContain("anchored on Solana");
    expect(warnings[0]?.detail).toContain(ANCHOR_NEXT_STEP);
    expect(warnings[0]?.detail).not.toMatch(NEXT_STEP);
  });

  it("is a mismatch when the log served is behind an anchor older than the grace", async () => {
    const f = forge();
    const anchor = { size: 400, root: "ab".repeat(32), blockTime: ANCHORED_AT };
    const now = clockAt(ANCHOR_PUBLISH_GRACE_MS + 60_000);
    const { result, mirror } = await check(f, { anchor, now });
    const warnings = failed(result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    const detail = warnings[0]?.detail ?? "";
    expect(detail).toMatch(/313 entries.*400 entries/);
    expect(detail).toContain(new Date(ANCHORED_AT * 1000).toISOString());
    expect(detail).toContain(new Date(now()).toISOString());
    expect(detail).toContain("16 minutes later");
    expect(detail).toMatch(/clock that runs fast/);
    expect(detail).toContain("check this computer's clock.");
    expect(detail).toContain(ANCHOR_NEXT_STEP);
    expect(detail).not.toMatch(NEXT_STEP);
    expect(mirror.requests.map((r) => r.url.slice(MIRROR.length + 1))).toEqual(["checkpoint"]);
  });

  it("is unchecked while the log has not yet published what it anchored", async () => {
    const f = forge();
    const anchor = { size: 400, root: "ab".repeat(32), blockTime: ANCHORED_AT };
    const cases: [CheckOpts, string][] = [
      [{ anchor, now: clockAt(ANCHOR_PUBLISH_GRACE_MS - 60_000) }, "14 minutes ago by this"],
      [
        { anchor: { ...anchor, blockTime: null }, now: clockAt(10 * ANCHOR_PUBLISH_GRACE_MS) },
        "at a time the RPC did not give",
      ],
    ];
    for (const [o, when] of cases) {
      const { result } = await check(f, o);
      expect(result.result).toBe("unchecked");
      if (result.result !== "unchecked") continue;
      expect(result.reason).toContain("400 entries");
      expect(result.reason).toContain(when);
      expect(result.reason).toContain("313 entries");
      expect(result.reason).toMatch(/try again in a few minutes/i);
      expect(result.reason).toContain("behind its own anchor");
      expect(result.reason).not.toMatch(/about to publish/);
    }
  });

  const GROWN =
    "says the log has grown when it could not be read and an anchor above the file's exists";
  it(GROWN, async () => {
    const f = forge();
    const faults = { checkpoint: { status: 503 } };
    const anchor = { size: 400, root: "ab".repeat(32), blockTime: ANCHORED_AT };
    const { result } = await check(f, { faults, anchor });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toMatch(/400 entries.*grown/);
    const within = { ...anchor, size: 313 };
    const plain = (await check(f, { faults, anchor: within })).result;
    if (plain.result === "unchecked") expect(plain.reason).not.toMatch(/grown/);
  });

  const RETIRED =
    "is not checked over a checkpoint of a retired log key its own record would re-add";
  it(RETIRED, async () => {
    const replay = keySlot(REGISTRY_WALLET, {
      role: "log",
      key: logKeyOf(LOG_SEED),
      action: "add",
    });
    const fixtureAdd = slotsOf(whole).slots[3]?.entry["msg"] as { item_hash: string };
    expect((replay.entry["msg"] as { item_hash: string }).item_hash).toBe(fixtureAdd.item_hash);
    const rotation = [
      keySlot(REGISTRY_WALLET, { role: "log", key: logKeyOf(NEXT_LOG_SEED), action: "add" }),
      keySlot(REGISTRY_WALLET, { role: "log", key: logKeyOf(LOG_SEED), action: "retire" }),
    ];
    const above = [...pads(20), replay, ...pads(300, 3000)];
    const f = forge({ extra: rotation, seed: NEXT_LOG_SEED, above });
    const warnings = failed((await check(f, { headSeed: LOG_SEED })).result);
    expect(warnings.map((w) => w.code)).toEqual(["LOG_MISMATCH"]);
    expect(warnings[0]?.detail).toContain("already in this owner's log");
  });
});

describe("checkAgainstLog's limits", () => {
  it("paces its requests to at most eight a second", async () => {
    const turns: number[] = [];
    const sleep = async (ms: number) => {
      turns.push(ms);
    };
    const { result, mirror } = await check(forge({ pads: 2300 }), { now: () => 0, sleep });
    expect(result.result).toBe("checked");
    expect(mirror.requests).toHaveLength(12);
    const starts = [0, ...turns].sort((x, y) => x - y);
    expect(starts).toHaveLength(12);
    for (let i = REQUESTS_PER_SECOND; i < starts.length; i++) {
      expect((starts[i] ?? 0) - (starts[i - REQUESTS_PER_SECOND] ?? 0)).toBeGreaterThanOrEqual(
        1000,
      );
    }
  });

  it("is unchecked when the log limits its requests", async () => {
    const faults = { "tile/entries/000": { status: 429 } };
    const { result } = await check(forge(), { faults });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toContain("limiting requests");
  });

  it("is unchecked past the limit of the whole check", async () => {
    const faults: Record<string, MirrorFault> = { [PARTIAL]: "stall" };
    const { result } = await check(forge(), { faults, timeoutMs: 60_000, limitMs: 50 });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toContain("did not end within");
  });

  it("is unchecked when a body is not sent within the limit of its request", async () => {
    const faults: Record<string, MirrorFault> = { "tile/entries/000": "stall-body" };
    const { result } = await check(forge(), { faults, timeoutMs: 50 });
    expect(result.result).toBe("unchecked");
    if (result.result === "unchecked") expect(result.reason).toContain("no answer within");
  });

  it("refuses a log's checkpoint above the cap, before any bundle", async () => {
    const f = forge();
    const head = signedNote(MAX_LOG_SIZE + 1, f.log.root);
    const { result, mirror } = await check(f, { head });
    expect(result.result).toBe("unchecked");
    expect(mirror.requests.map((r) => r.url.slice(MIRROR.length + 1))).toEqual(["checkpoint"]);
  });

  it("never throws: an anchor left out is none, a missing checkpoint unchecked", async () => {
    const f = forge();
    const mirror = fakeMirror({ entries: f.log.entries, start: f.start });
    const base = {
      file: f.file,
      address: OWNER_GIVEN,
      checkpoint: { size: f.log.size, root: f.log.root },
      genesisStart: f.genesisStart,
      keys: keyStateAt(f.file, TRUSTED, f.log.size, () => undefined),
      anchor: undefined as unknown as null,
      logUrl: MIRROR,
      fetchImpl: mirror.fetchImpl,
      sleep: async () => undefined,
    };
    const head = signedNote(f.log.size, f.log.root);
    const served = fakeMirror({ entries: f.log.entries, start: f.start, head });
    const left = await checkAgainstLog({ ...base, fetchImpl: served.fetchImpl });
    expect(left).toMatchObject({ result: "checked", anchor: "none" });
    const broken = { ...base, checkpoint: undefined as unknown as { size: number; root: string } };
    await expect(checkAgainstLog(broken)).resolves.toMatchObject({ result: "unchecked" });
    const odd = { ...base, anchor: 7 as unknown as null };
    await expect(checkAgainstLog(odd)).resolves.toMatchObject({ result: "unchecked" });
    expect(mirror.requests).toEqual([]);
  });

  it("refuses a genesis start that is not a hash, without a request", async () => {
    const { result, mirror } = await check(forge(), { genesisStart: "not a hash" });
    expect(result.result).toBe("unchecked");
    expect(mirror.requests).toEqual([]);
  });

  it("reports a genesis the file lacks", async () => {
    const warnings = failed((await check(forge({ leaveOut: [0] }))).result);
    expect(warnings.map((w) => w.code)).toEqual(["EXPORT_ENTRY_MISSING"]);
    expect(warnings[0]?.detail).toMatch(/: 0\./);
  });

  it("reads exactly 64 key records above the file's checkpoint", async () => {
    const adds = Array.from({ length: 64 }, (_, i) => {
      const key = `0x${(i + 1).toString(16).padStart(40, "0")}`;
      return keySlot(REGISTRY_WALLET, { role: "delegate", key, action: "add" });
    });
    const { result, mirror } = await check(forge({ above: adds }));
    expect(result).toMatchObject({ result: "checked", head: 377 });
    const bodies = mirror.requests.filter((r) => r.url.includes("/body/"));
    expect(bodies).toHaveLength(64);
  });
});
