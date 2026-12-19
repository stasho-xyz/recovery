import { createHash, createPrivateKey, createPublicKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";
import { expect, it } from "vitest";
import { ExportReadError } from "../src/export-source.js";
import { REGISTRY_KEYS, type RegistryKey } from "../src/log-proof.js";
import { isOwnerExport, parseOwnerExport, readOwnerExport } from "../src/owner-export.js";
import { verifyOwnerExport } from "../src/owner-export-verify.js";
import { FAILURE_CODES } from "../src/run.js";

const FIXTURES = new URL("./fixtures/owner-export/", import.meta.url);
const WHOLE_PATH = fileURLToPath(new URL("whole.ndjson", FIXTURES));
const whole = readFileSync(WHOLE_PATH, "utf8");
const empty = readFileSync(new URL("empty.ndjson", FIXTURES), "utf8");
/** The fixture's throwaway keys, as `apps/backend/scripts/records/owner-export-fixtures.ts`. */
const REGISTRY = new Wallet(`0x${"a1".repeat(32)}`).address.toLowerCase();
const ALICE = new Wallet(`0x${"c4".repeat(32)}`).address;
const STRANGER = new Wallet(`0x${"c6".repeat(32)}`).address;

/** A line read back as plain JSON: the tests reach into each kind's fields. */
type Line = any;
type Verified = ReturnType<typeof verifyOwnerExport>;

const TRUSTED: readonly RegistryKey[] = [{ address: REGISTRY, from: 0, to: null, reason: null }];

function verify(text: string, owner = ALICE, registry = TRUSTED): Verified {
  return verifyOwnerExport(parseOwnerExport(Buffer.from(text, "utf8")), owner, registry);
}

function failures(result: Verified): string[] {
  return result.warnings.filter((w) => FAILURE_CODES.has(w.code)).map((w) => w.code);
}

function linesOf(text: string): Line[] {
  return text
    .slice(0, -1)
    .split("\n")
    .map((line) => JSON.parse(line) as Line);
}

function textOf(lines: readonly Line[]): string {
  return lines.map((line) => `${JSON.stringify(line)}\n`).join("");
}

/** `lines` with `change` applied to the entry line at `pos`. */
function atEntry(text: string, pos: number, change: (line: Line) => Line | null): string {
  const lines = linesOf(text).map((l) => (l.kind === "entry" && l.pos === pos ? change(l) : l));
  return textOf(lines.filter((l) => l !== null));
}

/** The position of the first entry line that carries attachments. */
function attachedPos(text: string): number {
  return linesOf(text).find((l) => l.kind === "entry" && l.attachments !== undefined).pos;
}

/**
 * `text` with its `end` line made again over the lines before it, as a forger who rewrites the
 * end would; a file that does not end in an `end` line and a newline is left as it is.
 */
function rewriteEnd(text: string): string {
  if (!text.endsWith("\n")) return text;
  const lines = linesOf(text);
  if (lines.at(-1).kind !== "end") return text;
  const body = textOf(lines.slice(0, -1));
  const counts = { key: 0, export: 0, entry: 0 } as Record<string, number>;
  for (const line of lines.slice(0, -1)) {
    if (line.kind in counts) counts[line.kind] = (counts[line.kind] ?? 0) + 1;
  }
  const sha256 = createHash("sha256").update(body, "utf8").digest("hex");
  return body + `${JSON.stringify({ kind: "end", counts, sha256 })}\n`;
}

function cutLastLine(text: string): string {
  return text.slice(0, text.lastIndexOf("\n", text.length - 2) + 1);
}

function cutMidLine(text: string): string {
  return text.slice(0, text.indexOf('{"kind":"entry"') + 40);
}

function dropEntry(text: string): string {
  return atEntry(text, attachedPos(text), () => null);
}

function flipHex(hex: string): string {
  return (hex[0] === "0" ? "1" : "0") + hex.slice(1);
}

function breakPath(text: string): string {
  return atEntry(text, attachedPos(text), (l) => ({
    ...l,
    path: [flipHex(l.path[0]), ...l.path.slice(1)],
  }));
}

function breakAttachment(text: string): string {
  return atEntry(text, attachedPos(text), (l) => {
    const bytes = Buffer.from(l.attachments[0].bytes, "base64");
    bytes[0] = (bytes[0] ?? 0) ^ 1;
    return { ...l, attachments: [{ ...l.attachments[0], bytes: bytes.toString("base64") }] };
  });
}

function dropAttachment(text: string): string {
  return atEntry(text, attachedPos(text), ({ attachments: _gone, ...l }) => l);
}

function markErased(text: string): string {
  return atEntry(text, attachedPos(text), ({ attachments: _gone, ...l }) => ({
    ...l,
    erased: "attachment",
  }));
}

/** A signed note of `checkpoint`'s body, signed by the Ed25519 key of a throwaway seed. */
function resignedNote(checkpoint: string): string {
  const body = checkpoint.slice(0, checkpoint.indexOf("\n\n") + 1);
  const seed = Buffer.alloc(32, 0x5e);
  const der = Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), seed]);
  const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const publicKey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32);
  const origin = "stasho.xyz/records-log";
  const keyId = createHash("sha256")
    .update(Buffer.concat([Buffer.from(origin), Buffer.from([0x0a, 0x01]), publicKey]))
    .digest()
    .subarray(0, 4);
  const signature = sign(null, Buffer.from(body, "utf8"), key);
  return `${body}\n— ${origin} ${Buffer.concat([keyId, signature]).toString("base64")}\n`;
}

function resignCheckpoint(text: string): string {
  const lines = linesOf(text);
  lines[0] = { ...lines[0], checkpoint: resignedNote(lines[0].checkpoint) };
  return textOf(lines);
}

function foreignGenesis(text: string): string {
  const lines = linesOf(text);
  const entry = JSON.parse(Buffer.from(lines[1].entry, "base64").toString("utf8"));
  entry.registry = new Wallet(`0x${"e1".repeat(32)}`).address;
  lines[1] = { ...lines[1], entry: Buffer.from(JSON.stringify(entry)).toString("base64") };
  return textOf(lines);
}

function setPending(text: string): string {
  const lines = linesOf(text);
  lines[0] = { ...lines[0], pending: 1 };
  return textOf(lines);
}

/** The item hash of the `msg` entry stored in an entry line. */
function itemHashOf(line: Line): string {
  return JSON.parse(Buffer.from(line.entry, "base64").toString("utf8")).msg.item_hash;
}

it("reads the whole file with no failure", () => {
  const result = verify(whole);
  expect(failures(result)).toEqual([]);
  expect(result.records).toHaveLength(10);
  expect(result.records.map((r) => (r.source === "log" ? r.proven : r.source))).toEqual([
    ...Array(3).fill("export"),
    ...Array(7).fill(true),
  ]);
  expect(result.checkpoint).toMatchObject({ size: 13 });
  expect(result.checkpoint?.logKeys).toHaveLength(1);
  expect(result.warnings[0]?.code).toBe("EXPORT_COMPLETENESS_UNPROVEN");
  expect(result.newest).toEqual({ source: "log", pos: 12, at: 1_764_000_060_000, proven: true });
});

it("reads a stranger's empty file with no failure and no record", () => {
  const result = verify(empty, STRANGER);
  expect(failures(result)).toEqual([]);
  expect(result.records).toEqual([]);
});

it.each([
  ["the last line cut off", cutLastLine, "EXPORT_TRUNCATED"],
  ["cut in the middle of a line", cutMidLine, "EXPORT_TRUNCATED"],
  ["one entry line dropped, counts and hash rewritten", dropEntry, "OWNER_CHAIN_GAP"],
  ["one path byte changed", breakPath, "ENTRY_UNPROVEN"],
  ["one attachment byte changed", breakAttachment, "EXPORT_LINE_REJECTED"],
  ["one attachment left out", dropAttachment, "EXPORT_LINE_REJECTED"],
  ["an erased mark without an erase entry", markErased, "ERASURE_UNPROVEN"],
  ["a checkpoint signed by another key", resignCheckpoint, "CHECKPOINT_INVALID"],
  ["genesis naming an unknown registry key", foreignGenesis, "LOG_KEYS_UNTRUSTED"],
  ["pending above zero", setPending, "EXPORT_PENDING"],
])("%s is reported as %s", (_name, change, code) => {
  expect(failures(verify(rewriteEnd(change(whole))))).toContain(code);
});

it("reports a byte changed without the end line rewritten as EXPORT_TRUNCATED", () => {
  expect(failures(verify(breakPath(whole)))).toContain("EXPORT_TRUNCATED");
});

it("reports an end line whose counts do not fit as EXPORT_TRUNCATED", () => {
  const lines = linesOf(whole);
  const end = lines.at(-1);
  lines[lines.length - 1] = { ...end, counts: { ...end.counts, export: end.counts.export + 1 } };
  expect(failures(verify(textOf(lines)))).toEqual(["EXPORT_TRUNCATED"]);
});

it("reports lines after the end line as EXPORT_TRUNCATED", () => {
  expect(failures(verify(`${whole}${whole.split("\n")[5]}\n`))).toContain("EXPORT_TRUNCATED");
});

it("trusts only the registry keys it is given", () => {
  const result = verify(whole, ALICE, REGISTRY_KEYS);
  expect(failures(result)).toEqual(expect.arrayContaining(["LOG_KEYS_UNTRUSTED"]));
  expect(result.checkpoint).toBeNull();
});

it("refuses a file made for another wallet", () => {
  expect(() => verify(whole, STRANGER)).toThrow(ExportReadError);
  expect(() => verify(empty, ALICE)).toThrow(ExportReadError);
});

it("keeps a record whose signature holds when its proof does not", () => {
  const broken = rewriteEnd(breakPath(whole));
  const line = linesOf(whole).find((l) => l.kind === "entry" && l.pos === attachedPos(whole));
  const result = verify(broken);
  expect(failures(result)).toEqual(["ENTRY_UNPROVEN"]);
  const kept = result.records.find((r) => r.message.item_hash === itemHashOf(line));
  expect(kept).toMatchObject({ source: "log", proven: false });
});

it("ignores an entry of another owner and reports it", () => {
  const lines = linesOf(whole);
  const key = lines.find((l) => l.kind === "key" && l.pos === 3);
  const at = lines.findIndex((l) => l.kind === "entry");
  lines.splice(at, 0, { ...key, kind: "entry" });
  const result = verify(rewriteEnd(textOf(lines)));
  expect(failures(result)).toEqual(["EXPORT_LINE_REJECTED"]);
  expect(result.records.map((r) => r.message.item_hash)).not.toContain(itemHashOf(key));
});

it("lists a pre-genesis record erased by its hash as RECORD_ERASED", () => {
  const erase = linesOf(whole)
    .filter((l) => l.kind === "entry")
    .map((l) => JSON.parse(Buffer.from(l.entry, "base64").toString("utf8")))
    .find((e) => e.kind === "erase" && e.hash !== undefined);
  const result = verify(whole);
  expect(result.warnings).toContainEqual(
    expect.objectContaining({ code: "RECORD_ERASED", messageHash: erase.hash }),
  );
  expect(FAILURE_CODES.has("RECORD_ERASED")).toBe(false);
  expect(result.records.map((r) => r.message.item_hash)).not.toContain(erase.hash);
  expect(result.erasedWhole).toEqual([
    { pos: null, itemHash: erase.hash, class: null, ref: null, at: null, sender: null },
  ]);
});

it("marks a record whose attachment an erase entry took", () => {
  const erased = verify(whole).records.filter((r) => r.erased !== null);
  expect(erased.map((r) => [r.class, r.erased, r.attachments.size])).toEqual([
    ["project", "attachment", 0],
  ]);
});

it("tells the owner's export from a nightly export by its first line", async () => {
  expect(await isOwnerExport(WHOLE_PATH)).toBe(true);
  const nightly = fileURLToPath(
    new URL("./fixtures/messages/02-single-project.json", import.meta.url),
  );
  expect(await isOwnerExport(nightly)).toBe(false);
  const read = await readOwnerExport(WHOLE_PATH);
  expect(read).toEqual(parseOwnerExport(readFileSync(WHOLE_PATH)));
});

it("rejects a line out of the file's order", () => {
  const lines = linesOf(whole);
  const at = lines.findIndex((l) => l.kind === "export");
  const [moved] = lines.splice(at, 1);
  lines.splice(lines.length - 1, 0, moved);
  expect(failures(verify(rewriteEnd(textOf(lines))))).toEqual(["EXPORT_LINE_REJECTED"]);
});
