import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { Wallet } from "ethers";
import { afterAll, expect, it } from "vitest";
import { ExportReadError } from "../src/export-source.js";
import {
  MAX_EXPORT_BYTES,
  MAX_LINE_BYTES,
  MAX_LISTED_PROBLEMS,
  MAX_ATTACHMENTS_PER_LINE,
  parseOwnerExport,
  readOwnerExport,
  streamLines,
} from "../src/owner-export.js";
import type { RegistryKey } from "../src/log-proof.js";
import { verifyOwnerExport } from "../src/owner-export-verify.js";
import { FAILURE_CODES } from "../src/run.js";
import {
  type Line,
  LOG_SEED,
  REGISTRY_WALLET,
  type Slot,
  eraseByHashSlot,
  eraseSlot,
  keySlot,
  linesOf,
  logKeyOf,
  rebuilt,
  signedEnvelope,
  slotsOf,
  textOf,
  withEnd,
} from "./helpers/log-forge.js";

/**
 * An owner's export that is damaged, altered or hostile: every fault is reported under a failure
 * code, and every record whose own hash and signature hold is still answered.
 */

const whole = fixture("whole.ndjson");
const REGISTRY = REGISTRY_WALLET.address.toLowerCase();
/** The fixture's registry key, open: what a test or drill trusts. */
const TRUSTED: readonly RegistryKey[] = [{ address: REGISTRY, from: 0, to: null, reason: null }];
const ALICE = new Wallet(`0x${"c4".repeat(32)}`).address;
const STRANGER_WALLET = new Wallet(`0x${"c6".repeat(32)}`);
const ALICE_WALLET = new Wallet(`0x${"c4".repeat(32)}`);
const SCRATCH = mkdtempSync(join(tmpdir(), "owner-export-faults-"));

afterAll(() => {
  rmSync(SCRATCH, { recursive: true, force: true });
});

function fixture(name: string): string {
  return readFileSync(new URL(`./fixtures/owner-export/${name}`, import.meta.url), "utf8");
}

type Verified = ReturnType<typeof verifyOwnerExport>;

setFlagsFromString("--expose-gc");
const collect = runInNewContext("gc") as () => void;

/** What `read` answers, and the heap it holds on to once garbage is collected. */
function retained<T>(read: () => T): { value: T; bytes: number } {
  collect();
  const before = process.memoryUsage().heapUsed;
  const value = read();
  collect();
  return { value, bytes: process.memoryUsage().heapUsed - before };
}

function verify(text: string): Verified {
  return verifyOwnerExport(parseOwnerExport(Buffer.from(text, "utf8")), ALICE, TRUSTED);
}

function failures(result: Verified): string[] {
  return [...new Set(result.warnings.filter((w) => FAILURE_CODES.has(w.code)).map((w) => w.code))];
}

/** The lines of `whole` with `change` applied, and the end line made again. */
function changed(change: (lines: Line[]) => Line[]): string {
  return withEnd(change(linesOf(whole).slice(0, -1)));
}

function entryAt(lines: Line[], pos: number): Line {
  return lines.find((l) => l.kind === "entry" && l.pos === pos);
}

const decoded = (line: Line) => JSON.parse(Buffer.from(line.entry, "base64").toString("utf8"));

// I2: an export line the file's own erase entry erased.

it("refuses an export line of a record the file erased by its hash", () => {
  const { slots, exports } = slotsOf(whole);
  const deployment = exports.find((l) => l.class === "deployment");
  const erase = eraseByHashSlot(ALICE, deployment.envelope.item_hash);
  const text = rebuilt(whole, [...slots, erase]);
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  const hashes = result.records.map((r) => r.message.item_hash);
  expect(hashes).not.toContain(deployment.envelope.item_hash);
  expect(result.erasedWhole.map((e) => e.itemHash)).toContain(deployment.envelope.item_hash);
});

// I3: a damaged header or genesis line is reported, and the records are still answered.

it.each([
  [
    "a genesis line whose pos says 1",
    (l: Line[]) => l.map((x) => (x.kind === "genesis" ? { ...x, pos: 1 } : x)),
    ["LOG_KEYS_UNTRUSTED"],
  ],
  [
    "a genesis line with an unknown field",
    (l: Line[]) => l.map((x) => (x.kind === "genesis" ? { ...x, x: 1 } : x)),
    ["LOG_KEYS_UNTRUSTED"],
  ],
  [
    "no genesis line",
    (l: Line[]) => l.filter((x) => x.kind !== "genesis"),
    ["LOG_KEYS_UNTRUSTED", "CHECKPOINT_INVALID", "ENTRY_UNPROVEN", "OWNER_CHAIN_GAP"],
  ],
  [
    "a header whose pending is -1",
    (l: Line[]) => [{ ...l[0], pending: -1 }, ...l.slice(1)],
    ["EXPORT_PENDING"],
  ],
  [
    "a header whose checkpoint is not a string",
    (l: Line[]) => [{ ...l[0], checkpoint: 1 }, ...l.slice(1)],
    ["CHECKPOINT_INVALID", "ENTRY_UNPROVEN"],
  ],
])("%s is reported, and every record is still answered", (_name, change, codes) => {
  const result = verify(changed(change));
  expect(failures(result)).toEqual(expect.arrayContaining(codes));
  expect(result.records).toHaveLength(10);
});

it("still refuses a first line that is no owner's export header", () => {
  const lines = linesOf(whole);
  const notOurs = textOf([{ ...lines[0], format: "stasho-owner-export/2" }, ...lines.slice(1)]);
  expect(() => verify(notOurs)).toThrow(ExportReadError);
});

// I4: a hostile file is reported or refused, never a crash.

it("reports a file of 200,000 junk lines within a small memory delta", () => {
  const junk = '{"kind":"entry","pos":1}\n'.repeat(200_000);
  const lines = linesOf(whole);
  const text = textOf(lines.slice(0, -1)) + junk + textOf(lines.slice(-1));
  const bytes = Buffer.from(text, "utf8");
  const { value: file, bytes: grown } = retained(() => parseOwnerExport(bytes));
  const result = verifyOwnerExport(file, ALICE, TRUSTED);
  expect(failures(result)).toEqual(
    expect.arrayContaining(["EXPORT_LINE_REJECTED", "EXPORT_TRUNCATED"]),
  );
  expect(file.problems.length).toBeLessThanOrEqual(MAX_LISTED_PROBLEMS + 3);
  expect(file.problems.at(-2)?.detail).toContain("more faults of lines");
  expect(result.records).toHaveLength(10);
  expect(grown).toBeLessThan(16 * 1024 * 1024);
});

it("refuses a line longer than any honest line", () => {
  const long = Buffer.concat([
    Buffer.from(`${JSON.stringify(linesOf(whole)[0])}\n`),
    Buffer.alloc(MAX_LINE_BYTES + 1, 0x20),
  ]);
  expect(() => parseOwnerExport(long)).toThrow(`over ${MAX_LINE_BYTES} bytes`);
});

it("refuses, read as a stream, an over-long line and an over-size file", async () => {
  const header = `${JSON.stringify(linesOf(whole)[0])}\n`;
  const longLine = join(SCRATCH, "long.ndjson");
  writeFileSync(longLine, header);
  truncateSync(longLine, Buffer.byteLength(header) + MAX_LINE_BYTES + 1);
  await expect(readOwnerExport(longLine)).rejects.toThrow(`over ${MAX_LINE_BYTES} bytes`);
  const huge = join(SCRATCH, "huge.ndjson");
  writeFileSync(huge, header);
  truncateSync(huge, MAX_EXPORT_BYTES + 1);
  await expect(readOwnerExport(huge)).rejects.toThrow(`over the ${MAX_EXPORT_BYTES} bytes`);
});

// M1: the key records' rules, through a log rebuilt with the throwaway log seed.

const OTHER_LOG_KEY = logKeyOf(Buffer.alloc(32, 0x5e));
const ourLogKey = logKeyOf(LOG_SEED);
const stranger = STRANGER_WALLET;

it("rebuilds the honest fixture with no failure, so each case below fails for its change", () => {
  expect(failures(verify(rebuilt(whole, slotsOf(whole).slots)))).toEqual([]);
});

it.each<[string, () => Slot]>([
  [
    "adding a log key already valid",
    () => keySlot(REGISTRY_WALLET, { role: "log", key: ourLogKey, action: "add" }),
  ],
  [
    "retiring a log key that is not valid",
    () => keySlot(REGISTRY_WALLET, { role: "log", key: OTHER_LOG_KEY, action: "retire" }),
  ],
  [
    "a key record signed by a key that is not the registry",
    () => keySlot(stranger, { role: "log", key: OTHER_LOG_KEY, action: "add" }),
  ],
  [
    "re-adding the registry key in force",
    () => keySlot(REGISTRY_WALLET, { role: "registry", key: REGISTRY, action: "add" }),
  ],
  [
    "a key of the wrong scheme for its role",
    () =>
      keySlot(REGISTRY_WALLET, {
        role: "log",
        key: OTHER_LOG_KEY,
        action: "add",
        scheme: "secp256k1-address",
      }),
  ],
  [
    "a key record written under another address",
    () =>
      keySlot(
        REGISTRY_WALLET,
        { role: "log", key: OTHER_LOG_KEY, action: "add" },
        { owner: stranger.address },
      ),
  ],
  [
    "a key record whose body names another address",
    () =>
      keySlot(
        REGISTRY_WALLET,
        { role: "log", key: OTHER_LOG_KEY, action: "add" },
        { address: stranger.address },
      ),
  ],
  [
    "a key record body not in canonical JSON",
    () =>
      keySlot(
        REGISTRY_WALLET,
        { role: "log", key: OTHER_LOG_KEY, action: "add" },
        { body: (f) => JSON.stringify(f, null, 1) },
      ),
  ],
])("%s is LOG_KEYS_UNTRUSTED", (_name, make) => {
  const { slots } = slotsOf(whole);
  const text = rebuilt(whole, [...slots.slice(0, 4), make(), ...slots.slice(4)]);
  expect(failures(verify(text))).toContain("LOG_KEYS_UNTRUSTED");
});

it("a key record whose item_hash is already in its owner's log is LOG_KEYS_UNTRUSTED", () => {
  const { slots } = slotsOf(whole);
  const again = keySlot(REGISTRY_WALLET, { role: "log", key: ourLogKey, action: "add" });
  const firstAdd = slots[3]?.entry["msg"] as { item_hash: string };
  expect((again.entry["msg"] as { item_hash: string }).item_hash).toBe(firstAdd.item_hash);
  const retire = keySlot(REGISTRY_WALLET, { role: "log", key: ourLogKey, action: "retire" });
  const text = rebuilt(whole, [...slots.slice(0, 4), retire, again, ...slots.slice(4)]);
  const result = verify(text);
  expect(failures(result)).toContain("LOG_KEYS_UNTRUSTED");
  const said = result.warnings.filter((w) => w.code === "LOG_KEYS_UNTRUSTED").map((w) => w.detail);
  expect(said.join(" ")).toContain("already in this owner's log");
});

it("reports a gap in the key records' chain (a middle key line dropped)", () => {
  const text = changed((lines) => lines.filter((l) => !(l.kind === "key" && l.pos === 2)));
  expect(failures(verify(text))).toEqual([
    "LOG_KEYS_UNTRUSTED",
    "CHECKPOINT_INVALID",
    "ENTRY_UNPROVEN",
    "ERASURE_UNPROVEN",
  ]);
});

// Registry keys and their dates (spec 2026-12-19 § 5): a log cannot be started under a key
// retired as planned, and between a key's end and its hand-over the log's chain decides.

/** The fixture's genesis and key records were taken at these unix seconds. */
const GENESIS_AT = 1_764_000_000;
const KEYS_AT = 1_764_000_060;
const NEXT_WALLET = new Wallet(`0x${"a3".repeat(32)}`);
const NEXT = NEXT_WALLET.address.toLowerCase();
const OTHER_LOG_SEED = Buffer.alloc(32, 0x5e);
/** The fixture's delegate key, added by its key record 1. */
const DELEGATE = "0xa64C3a7dB2a92f47Bc3c0729563D8B1F351A62A4";

/**
 * A registry key of `address` (the fixture's by default), given its dates (unix seconds); a key
 * with an end is retired as planned unless `reason` says otherwise.
 */
function registryKey(
  to: number | null,
  address = REGISTRY,
  from = 0,
  reason: RegistryKey["reason"] = to === null ? null : "planned",
): RegistryKey {
  return { address, from, to, reason };
}

/** `slot` with its entry taken by the log `ms` milliseconds after `seconds` (unix seconds). */
function takenAt(slot: Slot, seconds: number, ms = 0): Slot {
  slot.entry["at"] = seconds * 1000 + ms;
  return slot;
}

/** The fixture rebuilt with `extra` appended after its last entry, its checkpoint by `seed`. */
function withAppended(extra: Slot[], seed?: Buffer): string {
  return rebuilt(whole, [...slotsOf(whole).slots, ...extra], seed === undefined ? {} : { seed });
}

/** The fixture rebuilt with its genesis taken `ms` milliseconds after `seconds`. */
function withGenesisAt(seconds: number, ms = 0): string {
  const { slots } = slotsOf(whole);
  takenAt(slots[0] as Slot, seconds, ms);
  return rebuilt(whole, slots);
}

function verifyWith(text: string, registry: readonly RegistryKey[]): Verified {
  return verifyOwnerExport(parseOwnerExport(Buffer.from(text, "utf8")), ALICE, registry);
}

/** A key record signed by `signer` (the fixture's registry key by default), taken at `seconds`. */
function signedAt(
  seconds: number,
  change: Parameters<typeof keySlot>[1],
  signer = REGISTRY_WALLET,
) {
  return takenAt(keySlot(signer, change), seconds);
}

const handOver = (seconds: number) =>
  signedAt(seconds, { role: "registry", key: NEXT, action: "add" });
const untrusted = (result: Verified) =>
  result.warnings.filter((w) => w.code === "LOG_KEYS_UNTRUSTED").map((w) => w.detail);

it("reads a log whose genesis names a retired key, dated before that key's planned end", () => {
  const result = verifyWith(whole, [registryKey(KEYS_AT + 100)]);
  expect(failures(result)).toEqual([]);
  expect(result.checkpoint).not.toBeNull();
});

it.each([
  ["a second after", GENESIS_AT - 1, 0],
  ["a millisecond after", GENESIS_AT, 1],
])("refuses a genesis dated %s the planned end of the key it names", (_name, to, ms) => {
  const result = verifyWith(withGenesisAt(GENESIS_AT, ms), [registryKey(to)]);
  expect(failures(result)).toContain("LOG_KEYS_UNTRUSTED");
  expect(untrusted(result)[0]).toContain("genesis");
  expect(result.checkpoint).toBeNull();
});

it("reads a genesis taken exactly at the planned end of the key it names", () => {
  expect(failures(verifyWith(withGenesisAt(KEYS_AT), [registryKey(KEYS_AT)]))).toEqual([]);
});

it("holds genesis's own time to the planned end, not the key records' after it", () => {
  const result = verifyWith(whole, [registryKey(GENESIS_AT + 30)]);
  expect(failures(result)).toEqual([]);
  expect(result.checkpoint).not.toBeNull();
});

it("reads a log begun before a take-back that ends its key as compromised before genesis", () => {
  const compromised = registryKey(GENESIS_AT - 86_400, REGISTRY, 0, "compromised");
  const next = signedAt(
    KEYS_AT + 250,
    { role: "log", key: OTHER_LOG_KEY, action: "add" },
    NEXT_WALLET,
  );
  const retire = signedAt(
    KEYS_AT + 260,
    { role: "log", key: ourLogKey, action: "retire" },
    NEXT_WALLET,
  );
  const text = withAppended([handOver(KEYS_AT + 200), next, retire], OTHER_LOG_SEED);
  const result = verifyWith(text, [compromised, registryKey(null, NEXT, KEYS_AT + 100)]);
  expect(failures(result)).toEqual([]);
  expect(result.checkpoint?.logKeys).toHaveLength(1);
});

it("reads a genesis dated before the start the list gives its key: only the end is held", () => {
  expect(failures(verifyWith(whole, [registryKey(null, REGISTRY, KEYS_AT + 100)]))).toEqual([]);
});

it.each<[string, Slot[], Buffer | undefined]>([
  [
    "a log key rotated after a theft's earliest time",
    [
      signedAt(KEYS_AT + 100, { role: "log", key: OTHER_LOG_KEY, action: "add" }),
      signedAt(KEYS_AT + 110, { role: "log", key: ourLogKey, action: "retire" }),
      handOver(KEYS_AT + 200),
    ],
    OTHER_LOG_SEED,
  ],
  [
    "an emergency retire in a planned rotation",
    [
      signedAt(KEYS_AT + 100, { role: "delegate", key: DELEGATE, action: "retire" }),
      handOver(KEYS_AT + 200),
    ],
    undefined,
  ],
])("counts a key record a key signed after its end and before its hand-over: %s", (_n, s, seed) => {
  const result = verifyWith(withAppended(s, seed), [registryKey(KEYS_AT), registryKey(null, NEXT)]);
  expect(failures(result)).toEqual([]);
  expect(result.checkpoint?.logKeys).toHaveLength(1);
});

it.each<[string, RegistryKey[]]>([
  ["holds the next key", [registryKey(KEYS_AT), registryKey(null, NEXT, KEYS_AT + 100)]],
  ["does not hold the next key", [registryKey(KEYS_AT)]],
])("counts the hand-over a key signs after its end, when the list %s", (_name, keys) => {
  const next = signedAt(
    KEYS_AT + 250,
    { role: "log", key: OTHER_LOG_KEY, action: "add" },
    NEXT_WALLET,
  );
  const result = verifyWith(withAppended([handOver(KEYS_AT + 200), next]), keys);
  expect(failures(result)).toEqual([]);
});

it.each<[string, RegistryKey[]]>([
  ["an open key", [registryKey(null)]],
  ["a retired key", [registryKey(KEYS_AT)]],
])("refuses what %s signs after the log holds its hand-over", (_name, keys) => {
  const late = signedAt(KEYS_AT + 300, { role: "log", key: ourLogKey, action: "retire" });
  const result = verifyWith(withAppended([handOver(KEYS_AT + 200), late]), keys);
  expect(failures(result)).toEqual(["LOG_KEYS_UNTRUSTED"]);
  expect(untrusted(result)).toHaveLength(1);
  expect(untrusted(result)[0]).toContain("not signed by the registry key in force");
  expect(result.checkpoint?.logKeys).toHaveLength(1);
});

it("judges a registry key the list does not hold by the log's chain alone", () => {
  const far = KEYS_AT + 10 ** 8;
  const next = signedAt(far, { role: "log", key: OTHER_LOG_KEY, action: "add" }, NEXT_WALLET);
  const result = verifyWith(withAppended([handOver(KEYS_AT + 200), next]), [registryKey(null)]);
  expect(failures(result)).toEqual([]);
});

// M1: the record rules.

it("refuses an export line whose class is not its body's", () => {
  const text = changed((lines) =>
    lines.map((l) =>
      l.kind === "export" && l.class === "project" ? { ...l, class: "permissions" } : l,
    ),
  );
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(result.records).toHaveLength(9);
});

it("refuses another owner's genuine export line", () => {
  const body = JSON.stringify({
    address: stranger.address,
    key: "security",
    content: { authorizations: [] },
    time: 1_763_000_000,
  });
  const envelope = signedEnvelope(stranger, "AGGREGATE", body);
  const line = { kind: "export", class: "permissions", envelope, body };
  const text = changed((lines) => {
    const at = lines.findIndex((l) => l.kind === "export");
    return [...lines.slice(0, at), line, ...lines.slice(at)];
  });
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(result.records.map((r) => r.message.item_hash)).not.toContain(envelope.item_hash);
});

it("refuses an entry whose owner is not its body's address exactly as written", () => {
  const { slots } = slotsOf(whole);
  const project = slots[5] as Slot;
  project.entry["owner"] = String(project.entry["owner"]).toLowerCase();
  const result = verify(rebuilt(whole, slots));
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(result.records).toHaveLength(9);
});

it("reports an attachment its body holds but does not name as one, and keeps the record", () => {
  const amend = entryAt(linesOf(whole), 9);
  const ref = JSON.parse(amend.body).ref as string;
  const creation = linesOf(whole).find((l) => l.envelope?.item_hash === ref);
  const extra = { hash: ref, bytes: Buffer.from(creation.body, "utf8").toString("base64") };
  const text = changed((lines) =>
    lines.map((l) =>
      l.kind === "entry" && l.pos === 9 ? { ...l, attachments: [...l.attachments, extra] } : l,
    ),
  );
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  const record = result.records.find((r) => r.class === "deployment-amend");
  expect(record?.attachments.has(ref)).toBe(false);
  expect(result.records).toHaveLength(10);
});

it("keeps no attachment the body does not name, or whose hash is not a hash", () => {
  const junk = Buffer.from("not named by the body");
  const unnamed = { hash: createHash("sha256").update(junk).digest("hex"), bytes: "" };
  const items = [unnamed, { hash: "a", bytes: "" }, { hash: "A".repeat(64), bytes: "" }];
  const text = changed((lines) =>
    lines.map((l) =>
      l.kind === "entry" && l.pos === 5 ? { ...l, attachments: [...l.attachments, ...items] } : l,
    ),
  );
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  expect(file.entries.find((e) => e.pos === 5)?.attachments).toHaveLength(1);
  const faults = file.problems.map((p) => p.detail).join("\n");
  expect(faults).toContain("an attachment the body does not name");
  expect(faults).toContain("an attachment's hash is not 64 lowercase hex characters");
  expect(failures(verifyOwnerExport(file, ALICE, TRUSTED))).toEqual(["EXPORT_LINE_REJECTED"]);
});

it("wants an erase entry of part all behind a record marked erased whole", () => {
  const text = changed((lines) =>
    lines.map((l) => {
      if (l.kind !== "entry" || l.pos !== 6) return l;
      const { body: _body, ...rest } = l;
      return { ...rest, erased: "all" };
    }),
  );
  const result = verify(text);
  expect(failures(result)).toEqual(["ERASURE_UNPROVEN"]);
});

it("lists a log record erased whole in erasedWhole, with its class", () => {
  const text = changed((lines) =>
    lines.map((l) => {
      if (l.kind !== "entry" || l.pos !== 7) return l;
      const { body: _body, ...rest } = l;
      return { ...rest, erased: "all" };
    }),
  );
  const result = verify(text);
  const hash = decoded(entryAt(linesOf(whole), 7)).msg.item_hash;
  expect(result.erasedWhole).toContainEqual({
    pos: 7,
    itemHash: hash,
    class: "agent-key-event",
    ref: null,
    at: decoded(entryAt(linesOf(whole), 7)).at,
    sender: decoded(entryAt(linesOf(whole), 7)).msg.sender,
  });
  expect(result.records.map((r) => r.message.item_hash)).not.toContain(hash);
  expect(failures(result)).toEqual(["ERASURE_UNPROVEN"]);
});

// M1, M2, M5: the reader's order and repeat checks, and faults that keep their record.

it.each<[string, (lines: Line[]) => Line[], string, number]>([
  [
    "key lines out of position order",
    (l) =>
      swap(
        l,
        (x) => x.kind === "key" && x.pos === 2,
        (x) => x.kind === "key" && x.pos === 3,
      ),
    "LOG_KEYS_UNTRUSTED",
    10,
  ],
  [
    "entry lines out of position order",
    (l) =>
      swap(
        l,
        (x) => x.kind === "entry" && x.pos === 8,
        (x) => x.kind === "entry" && x.pos === 9,
      ),
    "EXPORT_LINE_REJECTED",
    10,
  ],
  ["a second genesis line", (l) => [l[0], l[1], ...l.slice(1)], "LOG_KEYS_UNTRUSTED", 10],
  [
    "a repeated export line",
    (l) => repeat(l, (x) => x.kind === "export"),
    "EXPORT_LINE_REJECTED",
    10,
  ],
  [
    "a repeated entry line",
    (l) => repeat(l, (x) => x.kind === "entry" && x.pos === 8),
    "EXPORT_LINE_REJECTED",
    10,
  ],
  [
    "an unknown field on an entry line",
    (l) => l.map((x) => (x.kind === "entry" && x.pos === 8 ? { ...x, note: 1 } : x)),
    "EXPORT_LINE_REJECTED",
    10,
  ],
  [
    "an entry line's pos not its entry's",
    (l) => l.map((x) => (x.kind === "entry" && x.pos === 8 ? { ...x, pos: 99 } : x)),
    "EXPORT_LINE_REJECTED",
    10,
  ],
])("%s is reported as %s, each record answered once", (_name, change, code, records) => {
  const result = verify(changed(change));
  expect(failures(result)).toEqual([code]);
  expect(result.records).toHaveLength(records);
});

function swap(lines: Line[], a: (l: Line) => boolean, b: (l: Line) => boolean): Line[] {
  const [i, j] = [lines.findIndex(a), lines.findIndex(b)];
  const out = [...lines];
  [out[i], out[j]] = [out[j], out[i]];
  return out;
}

function repeat(lines: Line[], which: (l: Line) => boolean): Line[] {
  const at = lines.findIndex(which);
  return [...lines.slice(0, at + 1), lines[at], ...lines.slice(at + 1)];
}

it("reports an entry whose oprev is not its owner's previous leaf", () => {
  const { slots } = slotsOf(whole);
  (slots[8] as Slot).override = { oprev: "00".repeat(32) };
  expect(failures(verify(rebuilt(whole, slots)))).toEqual(["OWNER_CHAIN_GAP"]);
});

it("proves no record under a checkpoint no trusted log key signed", () => {
  const { slots } = slotsOf(whole);
  const result = verify(rebuilt(whole, slots, { seed: Buffer.alloc(32, 0x5e) }));
  expect(failures(result)).toEqual(["CHECKPOINT_INVALID", "ENTRY_UNPROVEN", "ERASURE_UNPROVEN"]);
  const log = result.records.filter((r) => r.source === "log");
  expect(log.map((r) => r.proven)).toEqual(Array(7).fill(false));
});

it("says when a file has no genesis line", () => {
  const result = verify(changed((lines) => lines.filter((l) => l.kind !== "genesis")));
  expect(result.warnings).toContainEqual({
    code: "LOG_KEYS_UNTRUSTED",
    detail: "no genesis line can be read",
  });
});

it("reads a body on an entry marked erased whole as a record, and reports the mark", () => {
  const text = changed((lines) =>
    lines.map((l) => (l.kind === "entry" && l.pos === 7 ? { ...l, erased: "all" } : l)),
  );
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(result.records).toHaveLength(10);
});

// Round 2, N1: what an erase entry of the file took is never answered, whatever the line says.

/** `whole` rebuilt with an erase of `part` of the entry at `target`, and the line `change`d. */
function erasedIn(target: number, part: "all" | "attachment", change: (l: Line) => Line): string {
  const { slots } = slotsOf(whole);
  const lines = linesOf(rebuilt(whole, [...slots, eraseSlot(slots[target] as Slot, part)]));
  const at = lines.findIndex((l) => l.kind === "entry" && l.pos === target);
  lines[at] = change(lines[at]);
  return withEnd(lines.slice(0, -1));
}

const hashAt = (pos: number) => decoded(entryAt(linesOf(whole), pos)).msg.item_hash as string;
const answered = (result: Verified) => result.records.map((r) => r.message.item_hash);

it("b1: a record the file's erase entry took whole, its body put back, mark dropped", () => {
  const result = verify(erasedIn(10, "all", (l) => l));
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(answered(result)).not.toContain(hashAt(10));
  expect(result.erasedWhole.map((e) => e.pos)).toContain(10);
});

it("b2: the same with the mark erased all kept", () => {
  const result = verify(erasedIn(10, "all", (l) => ({ ...l, erased: "all" })));
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(answered(result)).not.toContain(hashAt(10));
  const details = result.warnings.map((w) => w.detail).join("\n");
  expect(details).toContain("holds bytes the file's own erase entry took");
});

it("b0: the honest form of an erasure whole has no failure", () => {
  const honest = erasedIn(10, "all", ({ body: _body, ...l }) => ({ ...l, erased: "all" }));
  const result = verify(honest);
  expect(failures(result)).toEqual([]);
  expect(answered(result)).not.toContain(hashAt(10));
});

it("b3: an attachment the file's erase entry took, its bytes put back, mark dropped", () => {
  const result = verify(erasedIn(5, "attachment", (l) => l));
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  const record = result.records.find((r) => r.message.item_hash === hashAt(5));
  expect(record).toMatchObject({ erased: "attachment" });
  expect(record?.attachments.size).toBe(0);
});

/** `whole` with the erase line of an erasure of `target` copied in from a file that has it. */
function forgedErase(target: number, change: (l: Line) => Line = (l) => l): string {
  const forged = linesOf(erasedIn(target, "all", (l) => l)).find(
    (l) => l.kind === "entry" && l.pos === 13,
  );
  return changed((lines) => [
    ...lines.map((l) => (l.kind === "entry" && l.pos === target ? change(l) : l)),
    forged,
  ]);
}

it("an erase entry not in the file's tree takes nothing: the record is still answered", () => {
  const result = verify(forgedErase(10));
  expect(failures(result)).toContain("ENTRY_UNPROVEN");
  expect(answered(result)).toContain(hashAt(10));
});

it("an erase entry not in the tree cannot make a record vanish without a failure", () => {
  const result = verify(forgedErase(10, ({ body: _body, ...l }) => ({ ...l, erased: "all" })));
  expect(failures(result)).toEqual(expect.arrayContaining(["ENTRY_UNPROVEN", "ERASURE_UNPROVEN"]));
});

// Round 2, I4: attachments are bounded, and the cap keeps every code.

it("reports lines of 600,000 junk attachment items each, with a small memory delta", () => {
  const items = `[${Array(600_000).fill('{"hash":"a","bytes":""}').join(",")}]`;
  const lines = linesOf(whole);
  const at = lines.findIndex((l) => l.kind === "entry" && l.pos === 5);
  const base = JSON.stringify(lines[at]).slice(0, -1);
  const hostile = `${base.replace(/,"attachments":\[[^\]]*\]/, "")},"attachments":${items}}\n`;
  const text = textOf(lines.slice(0, at)) + hostile.repeat(3) + textOf(lines.slice(at + 1));
  const bytes = Buffer.from(text, "utf8");
  const { value: file, bytes: grown } = retained(() => parseOwnerExport(bytes));
  expect(file.entries.find((e) => e.pos === 5)?.attachments).toEqual([]);
  expect(failures(verifyOwnerExport(file, ALICE, TRUSTED))).toContain("EXPORT_LINE_REJECTED");
  expect(grown).toBeLessThan(16 * 1024 * 1024);
});

it(`keeps at most ${MAX_ATTACHMENTS_PER_LINE} attachments of one line`, () => {
  const hashes = Array.from({ length: MAX_ATTACHMENTS_PER_LINE + 1 }, (_, i) =>
    createHash("sha256").update(String(i)).digest("hex"),
  );
  const items = hashes.map((hash) => ({ hash, bytes: "" }));
  const projects = Object.fromEntries(hashes.map((hash, i) => [`p${i}`, { attachment: hash }]));
  const body = JSON.stringify({ content: projects });
  const text = changed((lines) =>
    lines.map((l) => (l.kind === "entry" && l.pos === 5 ? { ...l, body, attachments: items } : l)),
  );
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  expect(file.entries.find((e) => e.pos === 5)?.attachments).toHaveLength(MAX_ATTACHMENTS_PER_LINE);
  expect(file.problems.map((p) => p.detail).join("\n")).toContain("more than a body can name");
});

it("past the cap of listed faults still gives every code, and names what it left out", () => {
  const junk = Array(1_500).fill({ kind: "entry", pos: 1 });
  const text = changed((lines) => [lines[0], ...junk, ...lines.slice(1)]);
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  const result = verifyOwnerExport(file, ALICE, TRUSTED);
  expect(failures(result)).toEqual(
    expect.arrayContaining(["EXPORT_LINE_REJECTED", "LOG_KEYS_UNTRUSTED"]),
  );
  const summary = file.problems.find((p) => p.code === "EXPORT_FAULTS_UNLISTED");
  expect(summary?.detail).toMatch(/EXPORT_LINE_REJECTED \d+/);
  expect(summary?.detail).toMatch(/LOG_KEYS_UNTRUSTED \d+/);
});

it("splits a stream into lines, empty lines and chunk borders included", async () => {
  async function* chunks() {
    yield Buffer.from("a\n\nb");
    yield Buffer.from("c\n\n");
    yield Buffer.from("\nd");
  }
  const lines: [string, boolean][] = [];
  for await (const { bytes, ended } of streamLines(chunks())) lines.push([bytes.toString(), ended]);
  expect(lines).toEqual([
    ["a", true],
    ["", true],
    ["bc", true],
    ["", true],
    ["", true],
    ["d", false],
  ]);
});

it("past the cap of the checks' warnings still gives every code, and names the rest", () => {
  const strangers = Array.from({ length: 2_500 }, (_, i) => ({
    kind: "export",
    class: "permissions",
    envelope: {
      chain: "ETH",
      sender: STRANGER_WALLET.address,
      type: "AGGREGATE",
      item_hash: createHash("sha256").update(`stranger ${i}`).digest("hex"),
      signature: "0x00",
    },
    body: "{}",
  }));
  const text = changed((lines) => {
    const at = lines.findIndex((l) => l.kind === "export");
    const marked = lines.map((l) => {
      if (l.kind !== "entry" || l.pos !== 8) return l;
      const { attachments: _gone, ...rest } = l;
      return { ...rest, erased: "attachment" };
    });
    return [...marked.slice(0, at), ...strangers, ...marked.slice(at)];
  });
  const result = verify(text);
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED", "ERASURE_UNPROVEN"]);
  const summary = result.warnings.find((w) => w.code === "EXPORT_FAULTS_UNLISTED");
  expect(summary?.detail).toMatch(/EXPORT_LINE_REJECTED \d+/);
  expect(result.warnings.length).toBeLessThan(2_100);
});

it("an erase by hash not in the file's tree takes nothing: its export line is answered", () => {
  const { slots, exports } = slotsOf(whole);
  const deployment = exports.find((l) => l.class === "deployment");
  const erase = eraseByHashSlot(ALICE, deployment.envelope.item_hash);
  const forged = linesOf(rebuilt(whole, [...slots, erase])).find(
    (l) => l.kind === "entry" && l.pos === 13,
  );
  const result = verify(changed((lines) => [...lines, forged]));
  expect(failures(result)).toContain("ENTRY_UNPROVEN");
  expect(answered(result)).toContain(deployment.envelope.item_hash);
});

it("keeps no path longer than any tree's", () => {
  const steps = Array(65).fill("ab".repeat(32));
  const text = changed((lines) =>
    lines.map((l) => (l.kind === "entry" && l.pos === 8 ? { ...l, path: steps } : l)),
  );
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  expect(file.entries.find((e) => e.pos === 8)?.path).toEqual([]);
  expect(file.problems.map((p) => p.detail).join("\n")).toContain("at most 64 hashes");
});

// The minor pass: an attachment is named by the parsed body, as the log reads it.

/** `whole` rebuilt with entry 5's body made by `change` from its parsed form, signed again. */
function withBody5(change: (body: string, hash: string) => string): string {
  const { slots } = slotsOf(whole);
  const slot = slots[5] as Slot;
  const body = slot.extra["body"] as string;
  const hash = (slot.extra["attachments"] as Line[])[0].hash as string;
  const changedBody = change(body, hash);
  const msg = slot.entry["msg"] as Line;
  const signed = { ...signedEnvelope(ALICE_WALLET, msg.type, changedBody), scheme: msg.scheme };
  slot.entry["msg"] = signed;
  slot.extra["body"] = changedBody;
  return rebuilt(whole, slots);
}

it("keeps an attachment its parsed body names, even where the text escapes the hash", () => {
  const text = withBody5((body, hash) => {
    const escaped = `\\u00${hash.charCodeAt(0).toString(16)}${hash.slice(1)}`;
    return body.replace(`"attachment":"${hash}"`, `"attachment":"${escaped}"`);
  });
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  expect(file.entries.find((e) => e.pos === 5)?.attachments).toHaveLength(1);
  const result = verifyOwnerExport(file, ALICE, TRUSTED);
  expect(failures(result)).toEqual([]);
  expect(result.records.find((r) => r.message.item_hash === hashAt5(text))?.attachments.size).toBe(
    1,
  );
});

it("does not take a hash inside some other string value for an attachment's name", () => {
  const text = withBody5((body, hash) => {
    const parsed = JSON.parse(body);
    for (const project of Object.values(parsed.content) as Line[]) {
      delete project.attachment;
      project.public = { ...project.public, note: `see ${hash}` };
    }
    return JSON.stringify(parsed);
  });
  const file = parseOwnerExport(Buffer.from(text, "utf8"));
  expect(file.entries.find((e) => e.pos === 5)?.attachments).toEqual([]);
  expect(file.problems.map((p) => p.detail).join("\n")).toContain(
    "an attachment the body does not name",
  );
});

function hashAt5(text: string): string {
  return decoded(entryAt(linesOf(text), 5)).msg.item_hash;
}
