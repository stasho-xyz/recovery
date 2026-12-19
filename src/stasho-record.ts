import type { AlephMessage } from "./types.js";

/**
 * A port of the version 2 reader of `@stasho/records-log` (plan 9, decision 11): this tool has no
 * dependency on the package, so it keeps its own lists. The backend's
 * `tests/records-v2-cross-agreement.test.ts` holds each list and the reading equal to the
 * package's.
 */

type Content = AlephMessage["content"];
type Body = Record<string, unknown>;
type EnvelopeType = "AGGREGATE" | "POST";
type V2Class = { name: string; type: EnvelopeType; wire: string };

/** The `format` a version 2 body names first. */
export const RECORD_FORMAT = "stasho-record/2";

/** A version 2 body's top-level fields, in the one order they are written in. */
export const V2_FIELDS = ["format", "owner", "time", "class", "ref", "act", "content"] as const;

const V2_REQUIRED: readonly string[] = ["format", "owner", "time", "class", "content"];

/** The members a version 2 `act` may hold. */
export const ACT_FIELDS = ["agentKey"] as const;

/**
 * The classes written in version 2, each with the envelope type it is written with and its wire
 * name: the aggregate key or post type today's body of that class names.
 */
export const V2_CLASSES: ReadonlyMap<string, { type: EnvelopeType; wire: string }> = new Map([
  ["project", { type: "AGGREGATE", wire: "projects" }],
  ["deployment", { type: "POST", wire: "aleph-cloud-deployment" }],
  ["deployment-amend", { type: "POST", wire: "amend" }],
  ["agent-key-event", { type: "POST", wire: "stasho-agent-key-event" }],
  ["audit-anchor", { type: "AGGREGATE", wire: "audit-log-anchor" }],
  ["update-batch", { type: "POST", wire: "stasho-update-batch" }],
  ["vm", { type: "POST", wire: "stasho-vm-record" }],
  ["terms", { type: "POST", wire: "stasho-terms-record" }],
  ["case", { type: "POST", wire: "stasho-case-event" }],
  ["trial", { type: "POST", wire: "stasho-trial-record" }],
]);

/** The version 2 classes whose body may carry a `ref`. */
export const V2_REF_CLASSES: readonly string[] = ["deployment-amend", "update-batch"];

const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const HASH = /^[0-9a-f]{64}$/;
const KEY_ID = /^ak_[A-Za-z0-9_-]{1,32}$/;

/**
 * The tool's message content of a version 2 body, read as today's body of the same record would
 * parse: `owner` as `address`, the class's wire name as `key` (an aggregate) or `type` (a post),
 * `ref` when it has one, the class's content (for a project the map out of `content.projects`)
 * and `time` in seconds. `act` is checked and left out: the tool reads no agent key.
 *
 * Args:
 *   itemContent: The message's `item_content`, the bytes its item hash covers.
 *   type: The envelope type, when the caller knows it; a version 2 class must be written with it.
 *
 * Returns:
 *   The content, or null for a body that is not version 2: not a JSON object, or one whose first
 *   field is not `format`.
 *
 * Throws:
 *   Error naming the reason, for an unknown `format` or a version 2 body this reader refuses.
 */
export function stashoContent(itemContent: string, type?: string): Content | null {
  const parsed = parseObject(itemContent);
  if (parsed === null || Object.keys(parsed)[0] !== "format") return null;
  if (parsed["format"] !== RECORD_FORMAT) {
    refuse(`format ${JSON.stringify(parsed["format"])} is not ${RECORD_FORMAT}`);
  }
  checkFields(Object.keys(parsed));
  const owner = ownerOf(parsed["owner"]);
  const time = timeOf(parsed["time"]);
  const recordClass = classOf(parsed["class"], type);
  const ref = refOf(recordClass.name, own(parsed, "ref"));
  checkAct(own(parsed, "act"));
  const content = contentOf(recordClass.name, parsed["content"]);
  if (JSON.stringify(parsed) !== itemContent) refuse("body is not in canonical JSON form");
  const { wire } = recordClass;
  return {
    address: owner,
    ...(recordClass.type === "AGGREGATE" ? { key: wire } : { type: wire }),
    ...(ref === undefined ? {} : { ref }),
    content,
    time: time / 1000,
  };
}

function parseObject(text: string): Body | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  return isObject(parsed) ? parsed : null;
}

/** The top level holds only `V2_FIELDS`, each once, in that order, the required ones all. */
function checkFields(fields: readonly string[]): void {
  const order: readonly string[] = V2_FIELDS;
  let last = -1;
  for (const field of fields) {
    const at = order.indexOf(field);
    if (at === -1) refuse(`version 2 body has an unknown field ${JSON.stringify(field)}`);
    if (at <= last) refuse("version 2 body's fields are out of order");
    last = at;
  }
  const missing = V2_REQUIRED.find((field) => !fields.includes(field));
  if (missing !== undefined) refuse(`version 2 body has no ${missing}`);
}

function ownerOf(value: unknown): string {
  if (typeof value !== "string" || !ADDRESS.test(value)) refuse("owner is not a 0x address");
  return value;
}

function timeOf(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 0) {
    refuse("time is not integer Unix milliseconds");
  }
  return value as number;
}

/** A version 2 class, written with the envelope type `type` when the caller names one. */
function classOf(value: unknown, type: string | undefined): V2Class {
  const known = typeof value === "string" ? V2_CLASSES.get(value) : undefined;
  if (known === undefined) refuse(`class ${JSON.stringify(value)} is no version 2 class`);
  if (type !== undefined && known.type !== type) {
    refuse(`class ${String(value)} is not written as a ${type}`);
  }
  return { name: value as string, ...known };
}

function refOf(recordClass: string, ref: unknown): string | undefined {
  if (ref === undefined) return undefined;
  if (!V2_REF_CLASSES.includes(recordClass)) refuse(`${recordClass} body has a ref`);
  if (typeof ref !== "string" || !HASH.test(ref)) {
    refuse("ref is not 64 lowercase hex characters");
  }
  return ref;
}

/** `act`: absent, or an object holding `agentKey` alone, a key id. */
function checkAct(act: unknown): void {
  if (act === undefined) return;
  const members: readonly string[] = ACT_FIELDS;
  const keys = isObject(act) ? Object.keys(act) : [];
  if (keys.length === 0 || !keys.every((key) => members.includes(key))) {
    refuse("act is not an object holding agentKey alone");
  }
  const agentKey = (act as Body)["agentKey"];
  if (typeof agentKey !== "string" || !KEY_ID.test(agentKey)) {
    refuse("act.agentKey is not ak_ followed by 1 to 32 base64url characters");
  }
}

/** `content`: an object; a project's, exactly `{ projects }`, read as the map. */
function contentOf(recordClass: string, content: unknown): Body {
  if (!isObject(content)) refuse("version 2 content is not an object");
  if (recordClass !== "project") return content;
  const projects = own(content, "projects");
  if (Object.keys(content).length !== 1 || !isObject(projects)) {
    refuse("a version 2 project's content is not { projects } of a map");
  }
  return projects;
}

function isObject(value: unknown): value is Body {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function own(record: Body, key: string): unknown {
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

function refuse(reason: string): never {
  throw new Error(`stasho record: ${reason}`);
}
