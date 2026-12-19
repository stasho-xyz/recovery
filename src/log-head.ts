import { createHash } from "node:crypto";
import { type Run, type Stop, type Unusable, get, messageOf } from "./log-fetch.js";
import type { MsgEntry } from "./log-entry.js";
import { readCheckpoint } from "./log-proof.js";
import { type KeyRecord, type KeyState, continueKeys, logKeysOf } from "./owner-export-keys.js";

/**
 * How far the log runs (spec 2026-12-19-owner-export-log-check § 4.1a): the log's own checkpoint,
 * and the log keys in force at its size, the file's key chain continued by the key records the
 * log took after the file's checkpoint, each read with its body.
 */

/** The longest checkpoint note `readCheckpoint` reads. */
const MAX_NOTE_BYTES = 64 * 1024;
/** The longest body the log takes (`MAX_BODY_BYTES` of `@stasho/records-log`). */
const MAX_BODY_BYTES = 200_000;
/** The most key records read after the file's checkpoint. */
export const MAX_NEW_KEY_RECORDS = 64;

/** A key record the log took after the file's checkpoint, as its entry gives it. */
export type NewKeyRecord = Pick<KeyRecord, "pos" | "bytes"> & { entry: MsgEntry };
export type Head = ReturnType<typeof readCheckpoint>;

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/** The log's own signed checkpoint, or why it could not be read. */
export async function readHead(run: Run): Promise<{ kind: "head"; head: Head } | Unusable> {
  const fetched = await get(run, "checkpoint", MAX_NOTE_BYTES);
  if ("kind" in fetched) return fetched;
  try {
    return { kind: "head", head: readCheckpoint(utf8.decode(fetched.bytes)) };
  } catch (error) {
    return { kind: "unusable", reason: `its checkpoint cannot be read: ${messageOf(error)}` };
  }
}

/** The body named `hash`, held to its name, or why it could not be used. */
async function readBody(run: Run, hash: string): Promise<string | Unusable> {
  const path = `body/${hash}`;
  const fetched = await get(run, path, MAX_BODY_BYTES);
  if ("kind" in fetched) return fetched;
  const got = createHash("sha256").update(fetched.bytes).digest("hex");
  if (got !== hash) return { kind: "unusable", reason: `${path} does not hash to its name` };
  try {
    return utf8.decode(fetched.bytes);
  } catch {
    return { kind: "unusable", reason: `${path} is not UTF-8 text` };
  }
}

/**
 * Whether the log's checkpoint is signed by a log key in force at its size: the file's key chain
 * (`keys`, at the file's checkpoint) continued by the key records above it, read with their
 * bodies. A record the chain refuses, or a checkpoint no key in force signed, is another log.
 */
export async function checkHead(
  run: Run,
  a: { keys: KeyState; records: readonly NewKeyRecord[]; head: Head },
): Promise<"signed" | Stop> {
  if (a.records.length > MAX_NEW_KEY_RECORDS) {
    const reason =
      `it took more than ${MAX_NEW_KEY_RECORDS} key records after this file's checkpoint, ` +
      "more than this tool reads";
    return { kind: "unusable", reason };
  }
  const records: KeyRecord[] = [];
  for (const record of a.records) {
    const body = await readBody(run, record.entry.msg.item_hash);
    if (typeof body !== "string") return body;
    records.push({ ...record, body });
  }
  const { state, faults } = continueKeys(a.keys, records);
  const [first] = faults;
  if (first !== undefined) {
    return { kind: "mismatch", reason: `key record ${first.pos} does not hold: ${first.fault}` };
  }
  const keys = logKeysOf(state).map((key) => Uint8Array.from(Buffer.from(key, "hex")));
  if (keys.some((key) => a.head.signedBy(key))) return "signed";
  const size = a.head.size;
  const reason = `its checkpoint of ${size} entries is signed by no log key in force at that size`;
  return { kind: "mismatch", reason };
}
