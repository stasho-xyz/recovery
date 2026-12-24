import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Wallet } from "ethers";
import { afterAll, afterEach, expect, it } from "vitest";
import { type RunDeps, runRecover } from "../src/run.js";
import type { RecoveredDeployment, RecoveredProject, RecoveryOutput } from "../src/types.js";
import { encryptForTest } from "./helpers/envelope.js";
import {
  type Line,
  MIRROR,
  type MirrorFault,
  REGISTRY_WALLET,
  type Slot,
  checkableLog,
  eraseSlot,
  fakeMirror,
  fakeSolanaRpc,
  forgeLog,
  linesOf,
  padSlot,
  rebuilt,
  signedEnvelope,
  slotsOf,
  textOf,
  withEnd,
} from "./helpers/log-forge.js";
import { WALLET, exportLine, signedMessage } from "./helpers/signed-message.js";

/**
 * The run that rebuilds projects and deployments from an owner's export (plan
 * 2026-12-16-owner-export, Task 6): the file's order decides, never `time`; an erased newest
 * record shows no older state; addresses come from the signed records; no request is made.
 */

const FIXTURE = new URL("./fixtures/owner-export/whole.ndjson", import.meta.url);
const whole = readFileSync(FIXTURE, "utf8");
const ALICE_KEY = Buffer.from("c4".repeat(32), "hex");
const ALICE_WALLET = new Wallet(`0x${ALICE_KEY.toString("hex")}`);
const ALICE = ALICE_WALLET.address;
const DELEGATE = new Wallet(`0x${"a2".repeat(32)}`);
const STRANGER = new Wallet(`0x${"c6".repeat(32)}`);
const CHANNEL = "STASHO_CHANNEL_V1";
/** The addresses `apps/backend/scripts/records/owner-export-fixtures.ts` signs into its records. */
const STATIC_CID = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
const BUNDLE_HASH = "5d0f0c8a59c2a8f1f6e3d0a4b9e7c6d5a4b3c2d1e0f9a8b7c6d5e4f3a2b1c0d9";
/** A log entry's `at`, and a signed time inside the fixture's log, in seconds. */
const AT = 1_764_000_060_000;
const LOG_TIME = 1_764_000_100;
/** The Solana RPC a run without `--offline` asks. */
const RPC = "https://rpc.invalid/";

const SCRATCH = mkdtempSync(join(tmpdir(), "owner-export-run-"));
afterAll(() => {
  rmSync(SCRATCH, { recursive: true, force: true });
});

/** Every request a run made; each run but the one that allows the RPC must make none. */
let requested: string[] = [];
afterEach(() => {
  requested = [];
});

/** A `fetchImpl` that records the request and fails it: no test answers one. */
const recorded: typeof fetch = (input) => {
  requested.push(String(input));
  return Promise.reject(new Error("network used"));
};

let runs = 0;

/**
 * The run over `text` as ALICE's owner's export, with the log at `MIRROR`. `--offline` unless
 * `rpc` names the Solana RPC; offline, the run must make no request.
 */
async function recoverFrom(text: string, address = ALICE, rpc: string | null = null) {
  runs += 1;
  const file = join(SCRATCH, `run-${runs}.ndjson`);
  writeFileSync(file, text);
  const stderr: string[] = [];
  const deps: RunDeps = {
    fetchImpl: recorded,
    stderr: (line) => stderr.push(line),
    now: () => new Date("2026-12-18T12:00:00.000Z"),
    registry: [{ address: REGISTRY_WALLET.address.toLowerCase(), from: 0, to: null, reason: null }],
  };
  const args = {
    address,
    output: join(SCRATCH, `run-${runs}.json`),
    channel: CHANNEL,
    alephApi: "https://api.invalid",
    verbose: false,
    fromExport: file,
    log: MIRROR,
    ...(rpc === null ? { offline: true } : { solanaRpc: rpc }),
  };
  const { exitCode, output } = await runRecover(args, ALICE_KEY, deps);
  if (rpc === null) expect(requested).toEqual([]);
  return { exitCode, output: output as RecoveryOutput, stderr };
}

function projectOf(output: RecoveryOutput, id: string): RecoveredProject | undefined {
  return output.projects.find((p) => p.id === id);
}

function deploymentOf(output: RecoveryOutput, id: string): RecoveredDeployment | undefined {
  const all = [...output.projects, ...output.deletedProjects].flatMap((p) => p.deployments);
  return all.find((d) => d.id === id);
}

function codes(output: RecoveryOutput): string[] {
  return output.warnings.map((w) => w.code);
}

/** The fixture's export line of `cls`, its body parsed. */
function exportBody(cls: string): Record<string, any> {
  const line = linesOf(whole).find((l: Line) => l.kind === "export" && l.class === cls);
  return JSON.parse(line.body);
}

const PROJ_A = exportBody("project")["content"]["proj_a"];
const DEP_A1 = exportBody("deployment");
const CREATION_HASH = linesOf(whole).find((l: Line) => l.class === "deployment").envelope
  .item_hash as string;

/** A log entry of `cls` signed by `signer`, its body `fields` with ALICE's address. */
function recordSlot(
  signer: Wallet,
  type: "AGGREGATE" | "POST",
  cls: string,
  fields: Record<string, unknown>,
): Slot {
  const body = JSON.stringify({ address: ALICE, ...fields });
  const msg = { ...signedEnvelope(signer, type, body), scheme: "eip191-secp256k1" };
  const head = { v: 1, pos: 0, kind: "msg", at: AT, owner: ALICE, oseq: 0, oprev: "" };
  return { entry: { ...head, msg, class: cls }, kind: "entry", extra: { body } };
}

/** ALICE's record of `proj_a`, its public block's `framework` set to `framework`. */
function projectA(framework: string, time: number, signer: Wallet = ALICE_WALLET) {
  const entry = { ...PROJ_A, public: { ...PROJ_A["public"], framework } };
  return recordSlot(signer, "AGGREGATE", "project", {
    key: "projects",
    content: { proj_a: entry },
    time,
  });
}

/** The delegate's amend of `dep_a1` to `status`, its private half inline or named. */
function amendA1(
  status: string,
  time: number,
  half: { attachment: string } | null = null,
  ref = CREATION_HASH,
) {
  const inner = DEP_A1["content"];
  const content = {
    deploymentId: "dep_a1",
    projectId: "proj_a",
    schemaVersion: 4,
    public: { ...inner["public"], status },
    ...(half ?? { encrypted: inner["encrypted"] }),
  };
  return recordSlot(DELEGATE, "POST", "deployment-amend", {
    type: "amend",
    ref,
    content,
    time,
  });
}

/** The item hash of the record a slot's entry carries. */
function hashOf(slot: Slot): string {
  return (slot.entry["msg"] as { item_hash: string }).item_hash;
}

/** `slot` as a line whose attachment an erasure took, and the erase entry that took it. */
function erasedAttachment(slot: Slot): Slot[] {
  slot.extra = { ...slot.extra, erased: "attachment" };
  return [slot, eraseSlot(slot, "attachment")];
}

/** The fixture's slot at `pos` erased whole: its line keeps no bytes, and the erase entry. */
function erasedWholeAt(slots: Slot[], pos: number): Slot[] {
  const target = slots[pos] as Slot;
  target.extra = { erased: "all" };
  return [...slots, eraseSlot(target, "all")];
}

function withSlots(add: (slots: Slot[]) => Slot[]): string {
  return rebuilt(whole, add(slotsOf(whole).slots));
}

const A_HASH = "ab".repeat(32);

it("rebuilds projects, env vars, deleted projects and deployments with the network off", async () => {
  const { exitCode, output } = await recoverFrom(whole);
  expect(exitCode).toBe(0);
  expect(output).toMatchObject({
    complete: true,
    stats: { projectsRecovered: 2, deletedProjects: 1, deploymentsRecovered: 2 },
  });
  expect(projectOf(output, "proj_a")?.envVars).toEqual([{ key: "API_KEY", value: "fixture" }]);
  expect(projectOf(output, "proj_b")?.envVars).toEqual([{ key: "B_KEY", value: "b" }]);
  expect(output.deletedProjects.map((p) => p.id)).toEqual(["proj_c"]);
  expect(deploymentOf(output, "dep_a1")?.status).toBe("live");
  expect(output.stats.otherClassRecords).toBe(2);
  expect(output.erased).toEqual([]);
  expect(output.warnings[0]?.code).toBe("EXPORT_COMPLETENESS_UNPROVEN");
});

it("takes a static site's address from its signed URL, and a bundle's from bundleHash", async () => {
  const { output } = await recoverFrom(whole);
  expect(deploymentOf(output, "dep_a1")).toMatchObject({
    cid: STATIC_CID,
    artifactKind: "ipfs",
    storeStatus: "from-record",
  });
  expect(deploymentOf(output, "dep_b1")).toMatchObject({
    cid: BUNDLE_HASH,
    artifactKind: "storage",
    storeStatus: "from-record",
  });
  expect(codes(output).filter((c) => c === "STORE_FROM_RECORD")).toHaveLength(2);
});

it("lets the log's order decide between two records of one time, and over an earlier time", async () => {
  const time = LOG_TIME + 50;
  const sameTime = withSlots((s) => [...s, projectA("first", time), projectA("second", time)]);
  const tie = await recoverFrom(sameTime);
  expect(tie.output.complete).toBe(true);
  expect(projectOf(tie.output, "proj_a")?.framework).toBe("second");
  const backward = withSlots((s) => [
    ...s,
    projectA("first", time),
    projectA("second", time),
    projectA("third", time - 1000),
  ]);
  expect(projectOf((await recoverFrom(backward)).output, "proj_a")?.framework).toBe("third");
});

it("lets the log's order decide between two amends of one time", async () => {
  const time = LOG_TIME + 5;
  const { output } = await recoverFrom(withSlots((s) => [...s, amendA1("failed", time)]));
  expect(output.complete).toBe(true);
  expect(deploymentOf(output, "dep_a1")?.status).toBe("failed");
});

it("puts every log record after every pre-genesis record", async () => {
  const early = 1_000_000;
  const { output } = await recoverFrom(withSlots((s) => [...s, projectA("from-log", early)]));
  expect(output.complete).toBe(true);
  expect(projectOf(output, "proj_a")?.framework).toBe("from-log");
});

it("reports a project whose newest private half was erased, and shows no older state", async () => {
  const erasedEntry = { ...PROJ_A, encrypted: undefined, attachment: A_HASH };
  const newest = recordSlot(ALICE_WALLET, "AGGREGATE", "project", {
    key: "projects",
    content: { proj_a: erasedEntry },
    time: LOG_TIME + 60,
  });
  const { exitCode, output } = await recoverFrom(
    withSlots((s) => [...s, ...erasedAttachment(newest)]),
  );
  expect(exitCode).toBe(0);
  expect(output.complete).toBe(true);
  expect(projectOf(output, "proj_a")).toBeUndefined();
  expect(output.deletedProjects.map((p) => p.id)).not.toContain("proj_a");
  expect(output.erased).toEqual([{ kind: "project", id: "proj_a", messageHash: hashOf(newest) }]);
  expect(output.warnings).toContainEqual(
    expect.objectContaining({ code: "RECORD_ERASED", detail: expect.stringContaining("proj_a") }),
  );
});

it("drops an older record whose private half was erased, and keeps the later state", async () => {
  const { output } = await recoverFrom(whole);
  expect(output.deletedProjects.map((p) => p.id)).toEqual(["proj_c"]);
  expect(output.erased).toEqual([]);
  expect(output.warnings).toContainEqual(
    expect.objectContaining({ code: "RECORD_ERASED", detail: expect.stringContaining("proj_c") }),
  );
  expect(codes(output)).not.toContain("DECRYPT_FAILED");
  expect(codes(output)).not.toContain("MALFORMED_RECORD");
});

it("reports a deployment whose newest amend was erased, and shows no older status", async () => {
  const newest = amendA1("failed", LOG_TIME + 60, { attachment: A_HASH });
  const { exitCode, output } = await recoverFrom(
    withSlots((s) => [...s, ...erasedAttachment(newest)]),
  );
  expect(exitCode).toBe(0);
  expect(deploymentOf(output, "dep_a1")).toBeUndefined();
  expect(projectOf(output, "proj_a")?.deployments.map((d) => d.id)).toEqual([]);
  expect(output.erased).toEqual([
    { kind: "deployment", id: "dep_a1", messageHash: hashOf(newest) },
  ]);
  expect(output.warnings).toContainEqual(
    expect.objectContaining({ code: "RECORD_ERASED", detail: expect.stringContaining("dep_a1") }),
  );
});

it("reports a deployment whose chain ends on an erased amend, a newer off the chain", async () => {
  const ending = amendA1("failed", LOG_TIME + 60, { attachment: A_HASH });
  const offChain = amendA1("live", LOG_TIME + 61, null, "cd".repeat(32));
  const { output } = await recoverFrom(
    withSlots((s) => [...s, ...erasedAttachment(ending), offChain]),
  );
  expect(deploymentOf(output, "dep_a1")).toBeUndefined();
  expect(output.erased).toEqual([
    { kind: "deployment", id: "dep_a1", messageHash: hashOf(ending) },
  ]);
  expect(codes(output)).not.toContain("MALFORMED_RECORD");
});

it("marks every project older than a project record erased whole as maybe superseded", async () => {
  const { output } = await recoverFrom(withSlots((s) => erasedWholeAt(s, 5)));
  expect(output.complete).toBe(true);
  expect(projectOf(output, "proj_a")?.supersededByErased).toBe(true);
  expect(output.deletedProjects.find((p) => p.id === "proj_c")?.supersededByErased).toBeUndefined();
  const marked = output.warnings.filter((w) => w.code === "ERASURE_MAY_SUPERSEDE");
  expect(marked).toHaveLength(1);
  expect(marked[0]?.detail).toContain("1 project");
});

it("marks every deployment older than an amend erased whole as possibly superseded", async () => {
  const { output } = await recoverFrom(withSlots((s) => erasedWholeAt(s, 9)));
  expect(output.complete).toBe(true);
  expect(deploymentOf(output, "dep_a1")).toMatchObject({
    status: "building",
    supersededByErased: true,
  });
  expect(deploymentOf(output, "dep_b1")?.supersededByErased).toBe(true);
  expect(projectOf(output, "proj_a")?.supersededByErased).toBeUndefined();
  const marked = output.warnings.filter((w) => w.code === "ERASURE_MAY_SUPERSEDE");
  expect(marked).toHaveLength(1);
  expect(marked[0]?.detail).toContain("2 deployments");
});

it("marks nothing for a pre-genesis record erased by its hash, and keeps its warning", async () => {
  const { output } = await recoverFrom(whole);
  const erase = linesOf(whole)
    .filter((l: Line) => l.kind === "entry")
    .map((l: Line) => JSON.parse(Buffer.from(l.entry, "base64").toString("utf8")))
    .find((e: Line) => e.kind === "erase" && e.hash !== undefined);
  expect(output.warnings).toContainEqual(
    expect.objectContaining({ code: "RECORD_ERASED", messageHash: erase.hash }),
  );
  expect(codes(output)).not.toContain("ERASURE_MAY_SUPERSEDE");
  expect(JSON.stringify(output)).not.toContain("supersededByErased");
});

it("refuses a record a stranger signed for the owner, in the log and before genesis", async () => {
  const stranger = projectA("stranger", LOG_TIME + 60, STRANGER);
  const body = JSON.stringify({
    address: ALICE,
    key: "projects",
    content: { proj_a: { ...PROJ_A, public: { ...PROJ_A["public"], framework: "early" } } },
    time: 1_763_000_009,
  });
  const exportLines = slotsOf(whole).exports;
  const strangerLine = {
    kind: "export",
    class: "project",
    envelope: signedEnvelope(STRANGER, "AGGREGATE", body),
    body,
  };
  const text = rebuilt(whole, [...slotsOf(whole).slots, stranger], {
    exports: [...exportLines, strangerLine],
  });
  const { exitCode, output } = await recoverFrom(text);
  expect(exitCode).toBe(3);
  expect(output.complete).toBe(false);
  const untrusted = output.warnings.filter((w) => w.code === "UNTRUSTED_MESSAGE");
  expect(untrusted.map((w) => w.messageHash).sort()).toEqual(
    [hashOf(stranger), strangerLine.envelope.item_hash].sort(),
  );
  expect(output.stats.untrustedMessages).toBe(2);
  expect(projectOf(output, "proj_a")?.framework).toBe("nextjs-static");
});

it("counts the faults past the listing cap in exportLinesRejected", async () => {
  const lines = linesOf(whole);
  const junk = Array.from({ length: 1_200 }, () => "not json");
  const text = [...lines.slice(0, -1).map((l: Line) => JSON.stringify(l)), ...junk].join("\n");
  const { output } = await recoverFrom(`${text}\n`);
  expect(output.complete).toBe(false);
  expect(output.stats.exportLinesRejected).toBe(1_200);
});

it("exits 21 when the file is made for another wallet", async () => {
  const { exitCode, output, stderr } = await recoverFrom(whole, STRANGER.address);
  expect(exitCode).toBe(21);
  expect(output).toBeNull();
  expect(stderr.join("\n")).toContain("made for");
});

/** A nightly-export file of one wallet, its first record a security aggregate of `content`. */
async function nightlyRun(content: Record<string, unknown>) {
  const security = await signedMessage(WALLET, {
    type: "AGGREGATE",
    channel: CHANNEL,
    content: { address: WALLET.address, key: "security", content, time: 1_712_620_000 },
  });
  const project = await signedMessage(WALLET, {
    type: "AGGREGATE",
    channel: CHANNEL,
    content: {
      address: WALLET.address,
      key: "projects",
      time: 1_712_620_001,
      content: {
        p1: {
          id: "p1",
          public: {
            framework: "vite",
            deployTarget: "ipfs",
            createdAt: "2026-01-01T00:00:00.000Z",
            updatedAt: "2026-01-01T00:00:00.000Z",
          },
          encrypted: encryptForTest({ name: "site", source: "github" }),
        },
      },
    },
  });
  runs += 1;
  const file = join(SCRATCH, `nightly-${runs}.ndjson`);
  writeFileSync(file, `${exportLine(security)}\n${exportLine(project)}\n`);
  const args = {
    address: WALLET.address,
    output: join(SCRATCH, `nightly-${runs}.json`),
    channel: CHANNEL,
    alephApi: "https://api.invalid",
    verbose: false,
    fromExport: file,
  };
  const deps = { fetchImpl: recorded, stderr: () => {}, now: () => new Date(0) };
  return runRecover(args, Buffer.from("11".repeat(32), "hex"), deps);
}

it("still reads a nightly-export file as before", async () => {
  const { exitCode, output } = await nightlyRun({});
  expect(exitCode).toBe(0);
  expect(output?.projects.map((p) => p.name)).toEqual(["site"]);
  expect(output?.warnings[0]?.detail).toMatch(/^Read from an export\./);
  expect(output).not.toHaveProperty("erased");
  expect(output?.stats).not.toHaveProperty("otherClassRecords");
  expect(requested).toEqual([]);
});

it("without --offline the only requests are the log's and the RPC's", async () => {
  const { output } = await recoverFrom(whole, ALICE, RPC);
  expect(requested.some((url) => url.startsWith(RPC))).toBe(true);
  expect(requested.some((url) => url.startsWith(`${MIRROR}/`))).toBe(true);
  for (const url of requested) {
    expect(url.startsWith(RPC) || url.startsWith(`${MIRROR}/`), url).toBe(true);
  }
  expect(codes(output)).toContain("ANCHOR_UNCHECKED");
  expect(codes(output)).toContain("LOG_UNCHECKED");
  expect(output.complete).toBe(true);
  expect(deploymentOf(output, "dep_a1")?.storeStatus).toBe("from-record");
});

/** `slot`'s record, signed as it is, as an `export` line: a second place for one record. */
function asExportLine(slot: Slot, cls: string): Line {
  const { scheme: _scheme, ...envelope } = slot.entry["msg"] as Record<string, unknown>;
  return { kind: "export", class: cls, envelope, body: slot.extra["body"] };
}

/** The fixture with `slots` added to its log and `lines` to its records from before genesis. */
function withBoth(slots: Slot[], lines: Line[]): string {
  const { slots: logged, exports } = slotsOf(whole);
  return rebuilt(whole, [...logged, ...slots], { exports: [...exports, ...lines] });
}

function rejectedNaming(output: RecoveryOutput, slot: Slot) {
  return output.warnings.filter(
    (w) => w.code === "EXPORT_LINE_REJECTED" && w.messageHash === hashOf(slot),
  );
}

it("refuses a log record's copy before genesis, and the log's newer project wins", async () => {
  const older = projectA("v1-older", LOG_TIME + 50);
  const newest = projectA("v2-newest", LOG_TIME + 60);
  const { exitCode, output } = await recoverFrom(
    withBoth([older, newest], [asExportLine(newest, "project")]),
  );
  expect(exitCode).toBe(3);
  expect(output.complete).toBe(false);
  expect(rejectedNaming(output, newest)).toHaveLength(1);
  expect(rejectedNaming(output, newest)[0]?.detail).toContain("in the log at entry");
  expect(projectOf(output, "proj_a")?.framework).toBe("v2-newest");
});

it("refuses a log amend's copy before genesis, and the log's newer status wins", async () => {
  const newest = amendA1("failed", LOG_TIME + 60);
  const { exitCode, output } = await recoverFrom(
    withBoth([newest], [asExportLine(newest, "deployment-amend")]),
  );
  expect(exitCode).toBe(3);
  expect(rejectedNaming(output, newest)).toHaveLength(1);
  expect(deploymentOf(output, "dep_a1")?.status).toBe("failed");
});

/** ALICE's record of `proj_a` whose private half is an attachment the line holds. */
function projectAWithAttachment(framework: string, time: number): Slot {
  const { encrypted, ...rest } = PROJ_A;
  const bytes = Buffer.from(JSON.stringify(encrypted));
  const hash = createHash("sha256").update(bytes).digest("hex");
  const entry = { ...rest, public: { ...PROJ_A["public"], framework }, attachment: hash };
  const slot = recordSlot(ALICE_WALLET, "AGGREGATE", "project", {
    key: "projects",
    content: { proj_a: entry },
    time,
  });
  slot.extra = { ...slot.extra, attachments: [{ hash, bytes: bytes.toString("base64") }] };
  return slot;
}

it("refuses the copy of a record with an attachment, and the log's newer state wins", async () => {
  const older = projectAWithAttachment("v1-older", LOG_TIME + 50);
  const newest = projectAWithAttachment("v2-newest", LOG_TIME + 60);
  const { exitCode, output } = await recoverFrom(
    withBoth([older, newest], [asExportLine(newest, "project")]),
  );
  expect(exitCode).toBe(3);
  expect(rejectedNaming(output, newest)).toHaveLength(1);
  expect(projectOf(output, "proj_a")).toMatchObject({
    framework: "v2-newest",
    envVars: [{ key: "API_KEY", value: "fixture" }],
  });
});

it("refuses a record erased whole re-added before genesis, and it stays erased", async () => {
  const older = projectAWithAttachment("v1-older", LOG_TIME + 50);
  const erased = projectAWithAttachment("v2-erased", LOG_TIME + 60);
  const copy = asExportLine(erased, "project");
  erased.extra = { erased: "all" };
  const { exitCode, output } = await recoverFrom(
    withBoth([older, erased, eraseSlot(erased, "all")], [copy]),
  );
  expect(exitCode).toBe(3);
  expect(rejectedNaming(output, erased)).toHaveLength(1);
  expect(projectOf(output, "proj_a")).toMatchObject({
    framework: "v1-older",
    supersededByErased: true,
  });
  expect(codes(output)).not.toContain("MALFORMED_RECORD");
});

it("refuses nothing in an honest file, whose two sources hold distinct records", async () => {
  const { exitCode, output } = await recoverFrom(whole);
  expect(exitCode).toBe(0);
  expect(codes(output)).not.toContain("EXPORT_LINE_REJECTED");
});

/** ALICE's record of `proj_a` from before genesis, its framework `framework`. */
function exportProjectA(framework: string, time: number): Line {
  const slot = projectA(framework, time);
  return asExportLine(slot, "project");
}

it("orders records from before genesis by signed time, not by their lines", async () => {
  const lines = [
    exportProjectA("later-time", 1_763_000_010),
    exportProjectA("earlier", 1_763_000_005),
  ];
  const { output } = await recoverFrom(withBoth([], lines));
  expect(output.complete).toBe(true);
  expect(projectOf(output, "proj_a")?.framework).toBe("later-time");
});

it("reads a nightly file whose first record names the owner's export format", async () => {
  const note = '{"kind":"header","format":"stasho-owner-export/1"}';
  const { exitCode, output } = await nightlyRun({ note });
  expect(exitCode).toBe(0);
  expect(output?.projects.map((p) => p.name)).toEqual(["site"]);
  expect(output?.warnings[0]?.detail).toMatch(/^Read from an export\./);
  expect(requested).toEqual([]);
});

it("orders records from before genesis of one signed time by their lines", async () => {
  const time = 1_763_000_010;
  const lines = [exportProjectA("first-line", time), exportProjectA("second-line", time)];
  const { output } = await recoverFrom(withBoth([], lines));
  expect(projectOf(output, "proj_a")?.framework).toBe("second-line");
});

it("says a file with a damaged owner's export header is one, and exits 21", async () => {
  const [header, ...rest] = linesOf(whole);
  const altered = withEnd([{ ...header, format: "stasho-owner-export/2" }, ...rest.slice(0, -1)]);
  const junk = `{junk\n${textOf(rest)}`;
  for (const text of [altered, junk]) {
    const { exitCode, output, stderr } = await recoverFrom(text);
    expect(exitCode).toBe(21);
    expect(output).toBeNull();
    expect(stderr.join("\n")).toContain("damaged owner's export");
  }
});

it("reads a record the log repeats at its last place, and reports the repeat", async () => {
  const repeated = projectA("repeated", LOG_TIME + 50);
  const between = projectA("between", LOG_TIME + 55);
  const again = structuredClone(repeated);
  const { exitCode, output } = await recoverFrom(withBoth([repeated, between, again], []));
  expect(exitCode).toBe(3);
  const repeats = rejectedNaming(output, repeated);
  expect(repeats).toHaveLength(1);
  expect(repeats[0]?.detail).toMatch(/entry \d+ repeats entry \d+/);
  expect(projectOf(output, "proj_a")?.framework).toBe("repeated");
});

/** What a run asked, in order: each RPC request and answer, and each request to the log. */
type Events = string[];

type CheckedRun = {
  /** The log the mirror serves; the file is cut from it. */
  log: ReturnType<typeof checkableLog>;
  faults?: Record<string, MirrorFault>;
  /** The anchors the RPC lists, newest first; none makes every RPC request fail. */
  anchors?: { size: number; root: string }[];
  /** The RPC answers its first `getTransaction` with HTTP 429, as a public RPC under load. */
  refuseFirstTransaction?: boolean;
  offline?: boolean;
  verbose?: boolean;
};

/** The run over a file cut from `o.log`, the log at `MIRROR`, the RPC at `RPC`. */
async function recoverChecked(o: CheckedRun) {
  const events: Events = [];
  const mirror = fakeMirror(o.log.mirrored, o.faults);
  const listed = fakeSolanaRpc(o.anchors ?? [], events);
  let refused = o.refuseFirstTransaction !== true;
  const rpc: typeof fetch = (input, init) => {
    if (!refused && String(init?.body).includes('"getTransaction"')) {
      refused = true;
      return Promise.resolve(new Response("{}", { status: 429 }));
    }
    return listed(input, init);
  };
  const routed: typeof fetch = (input, init) => {
    const url = String(input);
    requested.push(url);
    if (url.startsWith(RPC)) return rpc(input, init);
    events.push("log:asked");
    return mirror.fetchImpl(input, init);
  };
  runs += 1;
  const file = join(SCRATCH, `checked-${runs}.ndjson`);
  writeFileSync(file, o.log.text);
  const stderr: string[] = [];
  const deps: RunDeps = {
    fetchImpl: routed,
    stderr: (line) => stderr.push(line),
    now: () => new Date("2026-12-18T12:00:00.000Z"),
    registry: [{ address: REGISTRY_WALLET.address.toLowerCase(), from: 0, to: null, reason: null }],
  };
  const args = {
    address: ALICE,
    output: join(SCRATCH, `checked-${runs}.json`),
    channel: CHANNEL,
    alephApi: "https://api.invalid",
    verbose: o.verbose === true,
    fromExport: file,
    solanaRpc: RPC,
    log: MIRROR,
    ...(o.offline === true ? { offline: true } : {}),
  };
  const { exitCode, output } = await runRecover(args, ALICE_KEY, deps);
  return { exitCode, output: output as RecoveryOutput, stderr, events };
}

const LOG_ORIGIN = new URL(MIRROR).origin;
/** The size of the fixture's log. */
const FIXTURE_SIZE = slotsOf(whole).slots.length;
const CHECKED_NOTICE =
  `Checked against the public log at ${LOG_ORIGIN}, which held ${FIXTURE_SIZE} entries: this ` +
  "file holds every one of yours among them, and every deployment of yours from before the log " +
  "started. Anything you changed after that may be missing from it.";
const ANCHOR_READ =
  `The newest anchor of any size that the Solana RPC at ${new URL(RPC).origin} listed for the ` +
  "log keys that signed this file's checkpoint was no larger than the log served.";
const TODAYS_LIMIT = "could have left out everything after any point";
const NEWEST_UNREAD =
  "The newest anchor on Solana could not be read, so the tool could not check that the log at " +
  `${LOG_ORIGIN} served its newest checkpoint: this rests on that log alone.`;

function noticeOf(output: RecoveryOutput): string {
  expect(output.warnings[0]?.code).toBe("EXPORT_COMPLETENESS_UNPROVEN");
  return output.warnings[0]?.detail ?? "";
}

/** The fixture's log, every entry in the file. */
const honestLog = () => checkableLog(whole, slotsOf(whole).slots);

it("runs the check in recover --from-export and names the origin in the notice", async () => {
  const { exitCode, output } = await recoverChecked({ log: honestLog() });
  expect(exitCode).toBe(0);
  expect(output.complete).toBe(true);
  expect(codes(output).filter((c) => c.startsWith("LOG_") || c.startsWith("EXPORT_B"))).toEqual([]);
  const notice = noticeOf(output);
  expect(notice).toContain(CHECKED_NOTICE);
  expect(notice).toContain(NEWEST_UNREAD);
  expect(notice).not.toContain(TODAYS_LIMIT);
});

it("names the RPC the newest anchor was read from, once the anchor was read", async () => {
  const log = honestLog();
  const file = slotsOf(log.text);
  const size = file.slots.length;
  const root = checkpointRoot(file.header.checkpoint);
  const { exitCode, output } = await recoverChecked({ log, anchors: [{ size, root }] });
  expect(exitCode).toBe(0);
  expect(codes(output).filter((c) => c.startsWith("ANCHOR_"))).toEqual([]);
  const notice = noticeOf(output);
  expect(notice).toContain(CHECKED_NOTICE);
  expect(notice).toContain(ANCHOR_READ);
  expect(notice).not.toContain(NEWEST_UNREAD);
});

it("says only the newest anchor was not read when the file's own anchor was", async () => {
  const above = [padSlot(STRANGER.address, 1), padSlot(STRANGER.address, 2)];
  const log = checkableLog(whole, slotsOf(whole).slots, { above });
  const file = slotsOf(log.text);
  const head = log.mirrored.head ?? "";
  const anchors = [
    { size: Number(head.split("\n")[1]), root: checkpointRoot(head) },
    { size: file.slots.length, root: checkpointRoot(file.header.checkpoint) },
  ];
  const run = await recoverChecked({ log, anchors, refuseFirstTransaction: true });
  expect(run.exitCode).toBe(0);
  expect(run.output.complete).toBe(true);
  const own = run.stderr.filter((line) => line.includes("Solana anchor:"));
  expect(own).toHaveLength(1);
  expect(own[0]).toContain(`anchoring size ${file.slots.length} with this file's root`);
  const notice = noticeOf(run.output);
  expect(notice).toContain(NEWEST_UNREAD);
  expect(notice).not.toContain(ANCHOR_READ);
});

/** The root of the first `size` entries of the log `text` is cut from. */
function rootAt(text: string, size: number): string {
  return forgeLog(text, slotsOf(text).slots.slice(0, size)).root;
}

it("follows the check's anchor: a smaller anchor read, the file's own not found", async () => {
  const log = honestLog();
  const smaller = { size: FIXTURE_SIZE - 3, root: rootAt(log.text, FIXTURE_SIZE - 3) };
  const { exitCode, output } = await recoverChecked({ log, anchors: [smaller] });
  expect(exitCode).toBe(0);
  const unchecked = output.warnings.find((w) => w.code === "ANCHOR_UNCHECKED");
  expect(unchecked?.detail).toContain(`none is an anchor of size ${FIXTURE_SIZE}`);
  expect(noticeOf(output)).toContain(ANCHOR_READ);
  expect(noticeOf(output)).toContain("of any size");
});

it("keeps today's notice when an anchor shows another history, the log's passed", async () => {
  const log = honestLog();
  const root = checkpointRoot(slotsOf(log.text).header.checkpoint);
  const anchors = [
    { size: FIXTURE_SIZE, root },
    { size: FIXTURE_SIZE, root: "cd".repeat(32) },
  ];
  const { exitCode, output, stderr } = await recoverChecked({ log, anchors });
  expect(exitCode).toBe(3);
  expect(codes(output)).toContain("ANCHOR_MISMATCH");
  expect(codes(output).filter((c) => c.startsWith("LOG_"))).toEqual([]);
  expect(stderr.join("\n")).toContain(`checked against the public log at ${LOG_ORIGIN}`);
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
});

it("keeps today's notice for a failure only the rebuild finds, the log's passed", async () => {
  const stranger = projectA("stranger", LOG_TIME + 60, STRANGER);
  const log = checkableLog(whole, [...slotsOf(whole).slots, stranger]);
  const { exitCode, output, stderr } = await recoverChecked({ log });
  expect(exitCode).toBe(3);
  expect(codes(output)).toContain("UNTRUSTED_MESSAGE");
  expect(codes(output).filter((c) => c.startsWith("LOG_") || c.startsWith("EXPORT_L"))).toEqual([]);
  expect(stderr.join("\n")).toContain(`checked against the public log at ${LOG_ORIGIN}`);
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
  expect(noticeOf(output)).not.toContain("holds every one");
});

it("says with --verbose how much it fetched from the log", async () => {
  const { stderr } = await recoverChecked({ log: honestLog(), verbose: true });
  const line = stderr.find((l) => l.includes("bytes fetched"));
  expect(line).toMatch(
    new RegExp(
      "^\\[recover\\] Public log: 3 requests, [1-9][0-9]* bytes fetched from the public log " +
        `at ${MIRROR}$`,
    ),
  );
});

/** The root a checkpoint note states, as hex. */
function checkpointRoot(note: string): string {
  return Buffer.from(note.split("\n")[2] ?? "", "base64").toString("hex");
}

it("asks the Solana RPC, and has its answer, before it asks the log", async () => {
  const { events } = await recoverChecked({ log: honestLog() });
  const firstLog = events.indexOf("log:asked");
  expect(firstLog).toBeGreaterThan(0);
  expect(events.lastIndexOf("rpc:answered")).toBeLessThan(firstLog);
  expect(events.slice(firstLog)).not.toContain("rpc:asked");
});

it("makes no request to the log with --offline, and says the check was not done", async () => {
  const { exitCode, output } = await recoverChecked({ log: honestLog(), offline: true });
  expect(requested).toEqual([]);
  expect(exitCode).toBe(0);
  const unchecked = output.warnings.filter((w) => w.code === "LOG_UNCHECKED");
  expect(unchecked).toHaveLength(1);
  expect(unchecked[0]?.detail).toContain("--offline");
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
});

it("is complete false and exit 3 when the log holds an entry the file lacks", async () => {
  const log = checkableLog(whole, slotsOf(whole).slots, { above: [padSlot(ALICE, 1)] });
  const { exitCode, output, stderr } = await recoverChecked({ log });
  expect(exitCode).toBe(3);
  expect(output.complete).toBe(false);
  expect(codes(output)).toContain("EXPORT_BEHIND_LOG");
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
  expect(noticeOf(output)).not.toContain("holds every one");
  expect(stderr.join("\n")).toContain("EXPORT_BEHIND_LOG");
});

it("leaves complete as it is when the log does not answer", async () => {
  const cases: Array<Record<string, MirrorFault>> = [
    { checkpoint: { status: 503 } },
    {
      checkpoint: { status: 429 },
    },
  ];
  for (const faults of cases) {
    const { exitCode, output } = await recoverChecked({ log: honestLog(), faults });
    expect(exitCode).toBe(0);
    expect(output.complete).toBe(true);
    const unchecked = output.warnings.filter((w) => w.code === "LOG_UNCHECKED");
    expect(unchecked).toHaveLength(1);
    expect(unchecked[0]?.detail).toContain(LOG_ORIGIN);
    expect(noticeOf(output)).toContain(TODAYS_LIMIT);
  }
});

it("keeps today's notice for a file that fails a check of its own, the log's passed", async () => {
  const newest = projectA("v2-newest", LOG_TIME + 60);
  const { slots, exports } = slotsOf(whole);
  const log = checkableLog(whole, [...slots, newest], {
    exports: [...exports, asExportLine(newest, "project")],
  });
  const { exitCode, output, stderr } = await recoverChecked({ log });
  expect(exitCode).toBe(3);
  expect(rejectedNaming(output, newest)).toHaveLength(1);
  expect(codes(output).filter((c) => c.startsWith("LOG_"))).toEqual([]);
  expect(stderr.join("\n")).toContain(`checked against the public log at ${LOG_ORIGIN}`);
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
  expect(noticeOf(output)).not.toContain("holds every one");
});

it("says the check was not made when the file's own checkpoint is not trusted", async () => {
  const log = honestLog();
  const lines = linesOf(log.text).slice(0, -1);
  const broken = withEnd([{ ...lines[0], checkpoint: 1 }, ...lines.slice(1)]);
  const { output } = await recoverChecked({ log: { ...log, text: broken } });
  expect(requested).toEqual([]);
  const unchecked = output.warnings.filter((w) => w.code === "LOG_UNCHECKED");
  expect(unchecked).toHaveLength(1);
  expect(unchecked[0]?.detail).toContain("checkpoint");
  expect(noticeOf(output)).toContain(TODAYS_LIMIT);
});

/** The owner's choice about the reminder to download an export, signed by `signer`. */
function reminder(choice: "on" | "off", time: number, signer: Wallet = ALICE_WALLET): Slot {
  const fields = { time, type: "stasho-export-reminder", content: { choice } };
  return recordSlot(signer, "POST", "export-reminder", fields);
}

it.each([
  ["as signed", ALICE],
  ["in lower case", ALICE.toLowerCase()],
])("reads the owner's reminder choices whole, counted, the address %s", async (_, address) => {
  const plain = await recoverFrom(whole, address);
  const choices = [reminder("off", LOG_TIME + 60), reminder("on", LOG_TIME + 61)];
  const { exitCode, output } = await recoverFrom(withSlots((s) => [...s, ...choices]), address);
  expect(exitCode).toBe(0);
  expect(output.complete).toBe(true);
  expect(output.stats).toEqual({ ...plain.output.stats, otherClassRecords: 4 });
  expect(output.projects).toEqual(plain.output.projects);
  expect(output.deletedProjects).toEqual(plain.output.deletedProjects);
});

it.each([
  ["a key the owner authorized", DELEGATE],
  ["a stranger", STRANGER],
])("refuses a reminder choice signed by %s: only the owner's wallet may", async (_, signer) => {
  const refused = reminder("off", LOG_TIME + 60, signer);
  const { exitCode, output } = await recoverFrom(
    withSlots((s) => [...s, refused, reminder("on", LOG_TIME + 61)]),
  );
  expect(exitCode).toBe(3);
  expect(output.complete).toBe(false);
  const untrusted = output.warnings.filter((w) => w.code === "UNTRUSTED_MESSAGE");
  expect(untrusted.map((w) => w.messageHash)).toEqual([hashOf(refused)]);
  expect(output.stats).toMatchObject({ untrustedMessages: 1, otherClassRecords: 3 });
});

it("refuses a reminder choice placed before the log started, whoever signed it", async () => {
  const early = reminder("off", 1_763_000_009);
  const { exitCode, output } = await recoverFrom(
    withBoth([], [asExportLine(early, "export-reminder")]),
  );
  expect(exitCode).toBe(3);
  expect(output.complete).toBe(false);
  expect(rejectedNaming(output, early).map((w) => w.detail)).toEqual([
    expect.stringContaining("no export-reminder record is from before the log started"),
  ]);
  expect(output.stats.otherClassRecords).toBe(2);
});
