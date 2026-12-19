import { readFileSync } from "node:fs";
import { Wallet } from "ethers";
import { expect, it } from "vitest";
import { parseOwnerExport } from "../src/owner-export.js";
import type { LogCheck } from "../src/log-check.js";
import { ownerExportLimits, verifyOwnerExport } from "../src/owner-export-verify.js";
import { FAILURE_CODES } from "../src/run.js";
import {
  type Line,
  REGISTRY_WALLET,
  type Slot,
  linesOf,
  rebuilt,
  signedEnvelope,
  slotsOf,
  withEnd,
} from "./helpers/log-forge.js";

/**
 * The limits notice of an owner's export: the two things its checks cannot show, and how recent
 * the file is, named by a value the log fixes (its own time of the owner's last entry) whenever
 * the file holds an entry of the owner's.
 */

const whole = fixture("whole.ndjson");
const REGISTRY = REGISTRY_WALLET.address.toLowerCase();
const TRUSTED = [{ address: REGISTRY, from: 0, to: null, reason: null }];
const ALICE_WALLET = new Wallet(`0x${"c4".repeat(32)}`);
const ALICE = ALICE_WALLET.address;
const STRANGER = new Wallet(`0x${"c6".repeat(32)}`).address;
/** The log's time of the fixture's genesis entry: when its log started. */
const GENESIS_AT = 1_764_000_000_000;
/** The log's time of every entry of the fixture's, entry 12 (the owner's last) included. */
const FIXTURE_AT = 1_764_000_060_000;
/** The log's time of the entries the cases below append. */
const LATER_AT = 1_764_000_070_000;
/** A signed time later than every entry's, in seconds as a record's content gives it. */
const LATE_SIGNED = 1_764_000_100 + 999_999;

type Verified = ReturnType<typeof verifyOwnerExport>;

function fixture(name: string): string {
  return readFileSync(new URL(`./fixtures/owner-export/${name}`, import.meta.url), "utf8");
}

function verify(text: string, owner = ALICE): Verified {
  return verifyOwnerExport(parseOwnerExport(Buffer.from(text, "utf8")), owner, TRUSTED);
}

function failures(result: Verified): string[] {
  return [...new Set(result.warnings.filter((w) => FAILURE_CODES.has(w.code)).map((w) => w.code))];
}

function notice(result: Verified): string {
  const first = result.warnings[0];
  expect(first?.code).toBe("EXPORT_COMPLETENESS_UNPROVEN");
  return first?.detail ?? "";
}

const iso = (ms: number) => new Date(ms).toISOString();

/** The sentence the notice gives for a file whose entries of the owner's run up to `pos`. */
function upTo(pos: number, at: number): string {
  return (
    `This file holds your entries in the log up to entry ${pos}, which the log took at ` +
    `${iso(at)}. Anything you changed after that may be missing from it.`
  );
}

/** The fixture's project `proj_a`, as its export line holds it. */
function projectA(): Record<string, unknown> {
  const line = linesOf(whole).find((l: Line) => l.kind === "export" && l.class === "project");
  return JSON.parse(line.body)["content"]["proj_a"];
}

/** A project record of the owner's, signed by the owner, its `content` and signed `time`. */
function projectRecord(content: Record<string, unknown>, time: number) {
  const body = JSON.stringify({ address: ALICE, key: "projects", content, time });
  return { envelope: signedEnvelope(ALICE_WALLET, "AGGREGATE", body), body };
}

/** `record` as an entry of the owner's in the log, taken at `at`. */
function entrySlot(record: ReturnType<typeof projectRecord>, at = LATER_AT): Slot {
  const msg = { ...record.envelope, scheme: "eip191-secp256k1" };
  const head = { v: 1, pos: 0, kind: "msg", at, owner: ALICE, oseq: 0, oprev: "" };
  return { entry: { ...head, msg, class: "project" }, kind: "entry", extra: { body: record.body } };
}

/** `record` as a line of the records from before genesis. */
function exportLine(record: ReturnType<typeof projectRecord>): Line {
  return { kind: "export", class: "project", envelope: record.envelope, body: record.body };
}

/** The fixture with `entries` appended to its log and `exports` added to its export lines. */
function withAdded(entries: Slot[], exports: Line[] = []): string {
  const original = slotsOf(whole);
  return rebuilt(whole, [...original.slots, ...entries], {
    exports: [...original.exports, ...exports],
  });
}

function framework(name: string): Record<string, unknown> {
  const project = projectA();
  return { ...project, public: { ...(project["public"] as object), framework: name } };
}

it("says both limits, and names the log's time of the owner's last entry", () => {
  const result = verify(whole);
  expect(failures(result)).toEqual([]);
  const detail = notice(result);
  expect(detail).toContain("could have left out everything after any point");
  expect(detail).toContain("records from before the log started are all there");
  expect(detail).toContain(upTo(12, FIXTURE_AT));
  expect(result.newest).toEqual({ source: "log", pos: 12, at: FIXTURE_AT, proven: true });
});

it("names the same last entry whatever signed time a record from before genesis gives", () => {
  const late = projectRecord({ proj_late: { ...projectA(), id: "proj_late" } }, LATE_SIGNED);
  const result = verify(withAdded([], [exportLine(late)]));
  expect(failures(result)).toEqual([]);
  expect(result.records.map((r) => r.message.item_hash)).toContain(late.envelope.item_hash);
  expect(notice(result)).toContain(upTo(12, FIXTURE_AT));
  expect(notice(result)).not.toContain(iso(LATE_SIGNED * 1000));
  expect(result.newest).toEqual(verify(whole).newest);
});

it("names the log's time of the last entry, not the later signed time of a copy of a record", () => {
  const older = projectRecord({ proj_a: framework("v1-older") }, 1_764_000_150);
  const newer = projectRecord({ proj_a: framework("v2-newest") }, 1_764_000_160);
  const result = verify(withAdded([entrySlot(older)], [exportLine(newer)]));
  expect(failures(result)).toEqual([]);
  expect(notice(result)).toContain(upTo(13, LATER_AT));
  expect(notice(result)).not.toContain(iso(1_764_000_160 * 1000));
  expect(result.newest).toEqual({ source: "log", pos: 13, at: LATER_AT, proven: true });
});

it("names the log's time of the last entry beside a record from before genesis signed later", () => {
  const older = projectRecord({ proj_a: framework("v1-older") }, 1_764_000_150);
  const other = projectRecord({ proj_zz: { ...projectA(), id: "proj_zz" } }, LATE_SIGNED);
  const result = verify(withAdded([entrySlot(older)], [exportLine(other)]));
  expect(failures(result)).toEqual([]);
  expect(notice(result)).toContain(upTo(13, LATER_AT));
  expect(notice(result)).not.toContain(iso(LATE_SIGNED * 1000));
});

/** The fixture's lines with no entry line, `exports` added and `change` applied, made whole. */
function withoutEntries(exports: Line[] = [], change = (lines: Line[]) => lines): string {
  const lines = linesOf(whole)
    .slice(0, -1)
    .filter((l: Line) => l.kind !== "entry");
  return withEnd(change([...lines, ...exports]));
}

/** The sentence for a file with no entry of the owner's, under a log that started at `ms`. */
const sinceStart = (ms: number) =>
  `This file holds no entry of yours in the log, which started at ${iso(ms)}. Anything you ` +
  "changed since then may be missing from it.";

const NOT_CHECKED =
  "This file holds no entry of yours in the log, and the time the log started could not be " +
  "checked, so the file does not show how recent it is.";

it("names the log's start, and no record's time, when the file holds no entry", () => {
  const late = projectRecord({ proj_late: { ...projectA(), id: "proj_late" } }, LATE_SIGNED);
  const result = verify(withoutEntries([exportLine(late)]));
  expect(failures(result)).toEqual([]);
  expect(result.records).toHaveLength(4);
  expect(result.newest).toEqual({ source: "export", logStartedAt: iso(GENESIS_AT) });
  const detail = notice(result);
  expect(detail).toContain(sinceStart(GENESIS_AT));
  expect(detail).not.toContain(iso(LATE_SIGNED * 1000));
  expect(detail).not.toContain(iso(1_763_000_002 * 1000));
  expect(detail).not.toContain("signed at");
});

it("reads a file with no entry and no record of the owner's the same way", () => {
  const result = verify(fixture("empty.ndjson"), STRANGER);
  expect(failures(result)).toEqual([]);
  expect(result.records).toEqual([]);
  expect(notice(result)).toContain(sinceStart(GENESIS_AT));
  expect(notice(result)).not.toContain("no record of yours");
});

it.each<[string, (lines: Line[]) => Line[]]>([
  ["no genesis line", (lines) => lines.filter((l) => l.kind !== "genesis")],
  ["no readable checkpoint", (lines) => [{ ...lines[0], checkpoint: 1 }, ...lines.slice(1)]],
])("names no time for the log's start with %s", (_name, change) => {
  const result = verify(withoutEntries([], change));
  expect(failures(result).length).toBeGreaterThan(0);
  expect(result.newest).toEqual({ source: "export", logStartedAt: null });
  expect(notice(result)).toContain(NOT_CHECKED);
  expect(notice(result)).not.toContain(iso(GENESIS_AT));
});

it("gives no log time for a last entry that is not in the checkpoint's tree", () => {
  const lines = linesOf(whole).slice(0, -1);
  const last = lines.find((l: Line) => l.kind === "entry" && l.pos === 12);
  const entry = JSON.parse(Buffer.from(last.entry, "base64").toString("utf8"));
  last.entry = Buffer.from(JSON.stringify({ ...entry, at: LATER_AT })).toString("base64");
  const result = verify(withEnd(lines));
  expect(failures(result)).toContain("ENTRY_UNPROVEN");
  expect(result.newest).toEqual({ source: "log", pos: 12, at: LATER_AT, proven: false });
  const detail = notice(result);
  expect(detail).toContain(
    "This file's last entry of yours, which gives itself as entry 12 of the log, could not be " +
      "checked against the log, so the file does not show how recent it is.",
  );
  expect(detail).not.toContain(iso(LATER_AT));
  expect(detail).not.toContain("which the log took at");
});

/** The notice's text with the check against the log given, else today's. */
function limitsWith(log: LogCheck | null): string {
  return ownerExportLimits(verify(whole).newest, log === null ? null : { log, rpc: RPC_AT }).detail;
}

const CHECKED_AT = "https://log.example";
const RPC_AT = "https://rpc.example";
const FETCHED = { requests: 3, bytes: 1200 };

function checkedLog(anchor: "read" | "none"): LogCheck {
  const checked = { result: "checked", origin: CHECKED_AT, size: 13, head: 40, lastEntry: 12 };
  return { ...checked, result: "checked", anchor, fetched: FETCHED };
}

it("names the log's origin and how many entries it held once the check against it passed", () => {
  const read = limitsWith(checkedLog("read"));
  expect(read).toBe(
    "Read from your export file. Its checks show that each record in it is genuine. Checked " +
      `against the public log at ${CHECKED_AT}, which held 40 entries: this file holds every ` +
      "one of yours among them, and every deployment of yours from before the log started. " +
      "Anything you changed after that may be missing from it. The newest anchor of any size " +
      `that the Solana RPC at ${RPC_AT} listed for the log keys that signed this file's ` +
      "checkpoint was no larger than the log served. This rests on that RPC's answer; a key " +
      "it could not be read for, and a log key that took over after that checkpoint, were not " +
      "counted. The checks cannot show one thing: that your projects, permissions and changes " +
      "to deployments from before the log started are all there.",
  );
  const none = limitsWith(checkedLog("none"));
  expect(none).toContain(
    "The newest anchor on Solana could not be read, so the tool could not check that the log " +
      `at ${CHECKED_AT} served its newest checkpoint: this rests on that log alone.`,
  );
  expect(none).not.toContain(RPC_AT);
  expect(none).not.toContain("no larger than the log served");
  expect(read).not.toContain("could have left out everything after any point");
});

it("keeps today's notice when the check was not made or failed", () => {
  const today = limitsWith(null);
  expect(today).toBe(notice(verify(whole)));
  expect(today).toContain("could have left out everything after any point");
  const unchecked = { result: "unchecked", reason: "the log did not answer", fetched: FETCHED };
  expect(limitsWith(unchecked as LogCheck)).toBe(today);
  const behind = { code: "EXPORT_BEHIND_LOG", detail: "older" };
  expect(limitsWith({ result: "failed", warnings: [behind], fetched: FETCHED })).toBe(today);
});
