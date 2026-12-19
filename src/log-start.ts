import { createHash } from "node:crypto";
import { type Run, type Stop, get } from "./log-fetch.js";
import type { OwnerExportFile } from "./owner-export.js";

/**
 * Step 4 of the log check (spec 2026-12-19-owner-export-log-check § 4.1): the log's start state,
 * held to the hash its genesis commits to, and the owner's deployments from before the log that
 * it lists.
 */

export const START_STATE = "start-state.json";
const MAX_START_STATE_BYTES = 64 * 1024 * 1024;

export type StartRead = { kind: "read"; lacking: string[] } | Stop;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** The start state's deployments, creation `item_hash` to owner, or why they cannot be read. */
function deploymentsOf(bytes: Buffer): Record<string, string> | string {
  let state: unknown;
  try {
    state = JSON.parse(bytes.toString("utf8"));
  } catch {
    return "it is not JSON";
  }
  const deployments = isRecord(state) ? state["deployments"] : undefined;
  if (!isRecord(deployments)) return "it lists no deployments";
  for (const owner of Object.values(deployments)) {
    if (typeof owner !== "string") return "a deployment's owner is not an address";
  }
  return deployments as Record<string, string>;
}

/**
 * The start state, held to `genesisStart`: the deployments of `owner` (lower case) in it that are
 * neither an export line of the file nor named by an erase-by-hash entry of the owner's.
 */
export async function readStart(
  run: Run,
  a: { file: OwnerExportFile; owner: string; genesisStart: string; erased: ReadonlySet<string> },
): Promise<StartRead> {
  const fetched = await get(run, START_STATE, MAX_START_STATE_BYTES);
  if ("kind" in fetched) return fetched;
  const got = createHash("sha256").update(fetched.bytes).digest("hex");
  if (got !== a.genesisStart) {
    const commits = `not to ${a.genesisStart}, the hash its genesis commits to`;
    return { kind: "mismatch", reason: `its ${START_STATE} hashes to ${got}, ${commits}` };
  }
  const deployments = deploymentsOf(fetched.bytes);
  if (typeof deployments === "string") {
    return { kind: "unusable", reason: `${START_STATE} cannot be read: ${deployments}` };
  }
  const exported = new Set(a.file.exports.map((line) => line.envelope.item_hash));
  const lacking = Object.entries(deployments)
    .filter(([hash, of]) => of.toLowerCase() === a.owner && !exported.has(hash))
    .filter(([hash]) => !a.erased.has(hash))
    .map(([hash]) => hash);
  return { kind: "read", lacking };
}
