import { open } from "node:fs/promises";
import { fetchAllMessages } from "./aleph-fetch.js";
import type { StoreResolver } from "./aleph-fetch.js";
import {
  EXPORT_COMPLETENESS_UNPROVEN,
  ExportReadError,
  droppedLineWarnings,
  exportFetcher,
  loadExport,
} from "./export-source.js";
import type { ExportSet } from "./export-source.js";
import { exportStoreResolver } from "./export-stores.js";
import { REGISTRY_ADDRESSES } from "./log-proof.js";
import { orchestrate } from "./orchestrate.js";
import type { OrchestrateResult } from "./orchestrate.js";
import { isOwnerExport, readOwnerExport } from "./owner-export.js";
import type { Checkpoint } from "./owner-export-keys.js";
import { ownerExportGathered } from "./owner-export-source.js";
import type { OwnerExportRebuild } from "./owner-export-source.js";
import { verifyOwnerExport } from "./owner-export-verify.js";
import { reconstruct } from "./reconstruct.js";
import { DEFAULT_SOLANA_RPC, readAnchor } from "./solana-anchor.js";
import { writeRecoveryFile } from "./write-output.js";
import type { MessageFetcher, RecoveryOutput, RecoveryWarning } from "./types.js";

/** Warning codes that mean a record was lost or could not be trusted. */
export const FAILURE_CODES: ReadonlySet<string> = new Set([
  "DECRYPT_FAILED",
  "MALFORMED_RECORD",
  "UNTRUSTED_MESSAGE",
  "ALEPH_MESSAGES_TRUNCATED",
  "STORE_FETCH_FAILED",
  "EXPORT_LINE_REJECTED",
  "EXPORT_TRUNCATED",
  "LOG_KEYS_UNTRUSTED",
  "CHECKPOINT_INVALID",
  "ENTRY_UNPROVEN",
  "OWNER_CHAIN_GAP",
  "ERASURE_UNPROVEN",
  "EXPORT_PENDING",
  "ANCHOR_MISMATCH",
]);

export interface RecoverArgs {
  address: string;
  output: string;
  channel: string;
  alephApi: string;
  verbose: boolean;
  /**
   * Read messages from this export file or directory; the network API is not asked. An owner's
   * export still asks the Solana RPC for check 7 unless `offline`.
   */
  fromExport?: string;
  /** The Solana RPC check 7 of an owner's export asks; `DEFAULT_SOLANA_RPC` when absent. */
  solanaRpc?: string;
  /** Leave check 7 of an owner's export undone: no request to Solana. */
  offline?: boolean;
}

export interface RunDeps {
  fetchImpl: typeof fetch;
  stderr: (line: string) => void;
  now: () => Date;
  /**
   * The registry addresses an owner's export is checked against; `REGISTRY_ADDRESSES` when
   * absent. For tests and drills only, never a flag: a flag would let a stranger's instructions
   * swap the root of trust.
   */
  registry?: readonly string[];
}

function buildFetcher(args: RecoverArgs, fetchImpl: typeof fetch): MessageFetcher {
  return ({ messageType, addresses }) =>
    fetchAllMessages(args.alephApi, args.channel, addresses, messageType, {
      fetchImpl,
      ...(messageType === "POST"
        ? { contentTypes: ["aleph-cloud-deployment", "amend"] }
        : { aggregateKeys: ["projects", "security"] }),
    });
}

/** Listed only when non-zero, so the live path's line stays as documented. */
function rejectedLines(count: number): string {
  return count > 0 ? `, ${count} rejected export lines` : "";
}

/** The lines printed to stderr after a run. */
export function summarize(output: RecoveryOutput, path: string): string[] {
  const { stats } = output;
  const lines = [
    `[recover] Wrote ${output.projects.length} projects (${output.deletedProjects.length} deleted), ` +
      `${stats.deploymentsRecovered} deployments, ${output.warnings.length} warnings to ${path}`,
  ];
  if (!output.complete) {
    lines.push(
      `[recover] INCOMPLETE: ${stats.decryptionFailures} decrypt failures, ` +
        `${stats.malformedRecords} malformed records, ${stats.untrustedMessages} untrusted messages, ` +
        `${stats.truncatedQueries} truncated queries, ` +
        `${stats.storeFetchFailures} store fetch failures` +
        `${rejectedLines(stats.exportLinesRejected)} (exit 3)`,
    );
  }
  return lines;
}

/** The messages a run hands to `reconstruct`, from whichever source, and what it adds. */
export interface Gathered {
  fetched: OrchestrateResult;
  stores?: StoreResolver;
  /** Before the fetch's warnings. */
  exportWarnings: RecoveryWarning[];
  /** After `reconstruct`'s warnings: the store resolver fills it while `reconstruct` runs. */
  storeWarnings: RecoveryWarning[];
  /** An owner's export only: what its output adds. */
  ownerExport?: OwnerExportRebuild;
}

async function gatherLive(args: RecoverArgs, deps: RunDeps): Promise<Gathered | null> {
  if (args.verbose) {
    deps.stderr(`[recover] Fetching messages from ${args.alephApi} (channel ${args.channel})...`);
  }
  try {
    const fetcher = buildFetcher(args, deps.fetchImpl);
    const fetched = await orchestrate({ fetcher }, args.address);
    return { fetched, exportWarnings: [], storeWarnings: [] };
  } catch (err) {
    deps.stderr(`error: network API unreachable at ${args.alephApi}: ${(err as Error).message}`);
    return null;
  }
}

/** The export, or null after saying why it cannot serve this channel. */
async function readExport(
  path: string,
  args: RecoverArgs,
  deps: RunDeps,
): Promise<ExportSet | null> {
  if (args.verbose) {
    deps.stderr(`[recover] Reading messages from the export at ${path} (channel ${args.channel})`);
  }
  let set: ExportSet;
  try {
    set = await loadExport(path, args.channel);
  } catch (err) {
    if (!(err instanceof ExportReadError)) throw err;
    deps.stderr(`error: cannot read the export at ${path}: ${err.message}`);
    return null;
  }
  if (args.verbose) {
    deps.stderr(`[recover] Read ${set.linesRead} lines, ${set.unused} on other channels not used`);
  }
  if (!set.messages.some((m) => m.channel === args.channel)) {
    const rejected = set.dropped.filter((d) => d.code === "EXPORT_LINE_REJECTED").length;
    const why = rejected > 0 ? ` that passed its checks (${rejected} lines rejected)` : "";
    deps.stderr(`error: the export at ${path} holds no message on channel ${args.channel}${why}`);
    return null;
  }
  return set;
}

async function gatherExport(
  path: string,
  args: RecoverArgs,
  deps: RunDeps,
): Promise<Gathered | null> {
  const set = await readExport(path, args, deps);
  if (set === null) return null;
  const fetched = await orchestrate({ fetcher: exportFetcher(set, args.channel) }, args.address);
  const stores = exportStoreResolver(set, args.channel, fetched.trustedSenders);
  return {
    fetched,
    stores,
    exportWarnings: [EXPORT_COMPLETENESS_UNPROVEN, ...droppedLineWarnings(set)],
    storeWarnings: stores.warnings,
  };
}

/**
 * Check 7 of an owner's export (`readAnchor`), as warnings: `ANCHOR_MISMATCH` (a failure) when
 * a log key anchored the checkpoint's size with another root; `ANCHOR_UNCHECKED` when the check
 * was not done; `ANCHOR_PARTLY_CHECKED` (not a failure) when the anchor was found but a key's
 * walk stopped before the end of its history, so a contrary anchor further back is not ruled
 * out; none when the anchor was found and every key was walked to the end. Each outcome is also
 * said on stderr.
 */
async function anchorWarnings(
  checkpoint: Checkpoint | null,
  args: RecoverArgs,
  deps: RunDeps,
): Promise<RecoveryWarning[]> {
  if (checkpoint === null) return [];
  if (args.offline === true) {
    const detail =
      "check 7 not done: --offline was given, so no Solana RPC was asked for the anchor of " +
      `the checkpoint at size ${checkpoint.size}.`;
    deps.stderr(`[recover] Solana anchor: ${detail}`);
    return [{ code: "ANCHOR_UNCHECKED", detail }];
  }
  const rpcUrl = args.solanaRpc ?? DEFAULT_SOLANA_RPC;
  const reading = await readAnchor({ ...checkpoint, rpcUrl, fetchImpl: deps.fetchImpl });
  deps.stderr(`[recover] Solana anchor: ${reading.detail}`);
  if (reading.result === "anchored") {
    return reading.whole ? [] : [{ code: "ANCHOR_PARTLY_CHECKED", detail: reading.detail }];
  }
  const code = reading.result === "mismatch" ? "ANCHOR_MISMATCH" : "ANCHOR_UNCHECKED";
  return [{ code, detail: reading.detail }];
}

/** An owner's export at `path`, read, checked and gathered; null after saying why it cannot be. */
async function gatherOwnerExport(
  path: string,
  args: RecoverArgs,
  deps: RunDeps,
): Promise<Gathered | null> {
  if (args.verbose) deps.stderr(`[recover] Reading your owner's export at ${path}`);
  try {
    const file = await readOwnerExport(path);
    const verified = verifyOwnerExport(file, args.address, deps.registry ?? REGISTRY_ADDRESSES);
    if (args.verbose) {
      deps.stderr(`[recover] Checked ${verified.records.length} records of yours in the file`);
    }
    const gathered = await ownerExportGathered(verified, args, file);
    gathered.exportWarnings.push(...(await anchorWarnings(verified.checkpoint, args, deps)));
    return gathered;
  } catch (err) {
    if (!(err instanceof ExportReadError)) throw err;
    deps.stderr(`error: cannot read the export at ${path}: ${err.message}`);
    return null;
  }
}

/** Whether `path` is an owner's export; anything unreadable is left to the nightly reader. */
async function ownerExportAt(path: string): Promise<boolean> {
  try {
    return await isOwnerExport(path);
  } catch (err) {
    if (err instanceof ExportReadError) return false;
    throw err;
  }
}

/** The most bytes read to tell a damaged owner's export from a nightly export. */
const HEAD_BYTES = 64 * 1024;
/** The prefix of every owner's export format name. */
const OWNER_FORMAT = "stasho-owner-export/";

/** The first bytes of the file at `path` as text, or null for anything but a readable file. */
async function headOf(path: string): Promise<string | null> {
  try {
    const handle = await open(path, "r");
    try {
      if (!(await handle.stat()).isFile()) return null;
      const buffer = Buffer.alloc(HEAD_BYTES);
      const { bytesRead } = await handle.read(buffer, 0, HEAD_BYTES, 0);
      return buffer.subarray(0, bytesRead).toString("utf8");
    } finally {
      await handle.close();
    }
  } catch {
    return null;
  }
}

/**
 * Whether a first line is an owner's export header by its own shape: an object whose `kind` is
 * `header` or whose `format` names the owner's export, or, when it does not parse, a line that
 * starts as a header does. The format's name elsewhere in the line, inside a nightly record's
 * content, does not count.
 */
function headerShaped(first: string): boolean {
  let value: unknown;
  try {
    value = JSON.parse(first);
  } catch {
    return first.startsWith('{"kind":"header"');
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const { kind, format } = value as Record<string, unknown>;
  return kind === "header" || (typeof format === "string" && format.startsWith(OWNER_FORMAT));
}

/**
 * Whether a file that is not a readable owner's export still shows itself as one: its first
 * line is shaped as a header (`headerShaped`), or its second line is a `genesis` line. No line
 * of a nightly export, an Aleph message, is either.
 */
async function damagedOwnerExport(path: string): Promise<boolean> {
  const head = await headOf(path);
  if (head === null) return false;
  const [first = "", second = ""] = head.split("\n");
  return headerShaped(first) || second.startsWith('{"kind":"genesis"');
}

async function gather(args: RecoverArgs, deps: RunDeps): Promise<Gathered | null> {
  const path = args.fromExport;
  if (path === undefined) return gatherLive(args, deps);
  if (await ownerExportAt(path)) return gatherOwnerExport(path, args, deps);
  if (await damagedOwnerExport(path)) {
    deps.stderr(
      `error: the export at ${path} is a damaged owner's export: its first line is not a ` +
        "readable stasho-owner-export/1 header",
    );
    return null;
  }
  return gatherExport(path, args, deps);
}

const UNLISTED_REJECTED = /\bEXPORT_LINE_REJECTED (\d+)\b/;

/**
 * Lines rejected: each `EXPORT_LINE_REJECTED`, and those an owner's export counts past its
 * listing cap in an `EXPORT_FAULTS_UNLISTED` summary.
 */
function rejectedLineCount(warnings: readonly RecoveryWarning[]): number {
  let count = 0;
  for (const w of warnings) {
    if (w.code === "EXPORT_LINE_REJECTED") count += 1;
    if (w.code === "EXPORT_FAULTS_UNLISTED") {
      count += Number(UNLISTED_REJECTED.exec(w.detail)?.[1] ?? 0);
    }
  }
  return count;
}

/** What an owner's export adds to the output: the erased items and the other classes' count. */
function ownerExportAdds(rebuild: OwnerExportRebuild | undefined) {
  if (rebuild === undefined) return { stats: {}, output: {} };
  const stats = { otherClassRecords: rebuild.otherClassRecords };
  return { stats, output: { erased: rebuild.erased } };
}

/**
 * Fetch (or read from `--from-export`), reconstruct and write the recovery file; exit 3 when
 * anything was lost, 20 when the network API is unreachable, 21 when the export is unreadable.
 */
export async function runRecover(
  args: RecoverArgs,
  userPrivKey: Buffer,
  deps: RunDeps,
): Promise<{ exitCode: 0 | 3 | 20 | 21; output: RecoveryOutput | null }> {
  const gathered = await gather(args, deps);
  if (gathered === null) {
    return { exitCode: args.fromExport === undefined ? 20 : 21, output: null };
  }
  const { fetched } = gathered;
  if (args.verbose) {
    deps.stderr(
      `[recover] Fetched ${fetched.aggregates.length} AGGREGATE + ${fetched.posts.length} POST messages`,
    );
  }
  if (args.verbose && fetched.otherWalletMessages > 0) {
    deps.stderr(
      `[recover] Skipped ${fetched.otherWalletMessages} messages addressed to other wallets`,
    );
  }
  const result = await reconstruct(
    fetched.aggregates,
    fetched.posts,
    userPrivKey,
    args.alephApi,
    args.channel,
    { fetchImpl: deps.fetchImpl, ...(gathered.stores ? { stores: gathered.stores } : {}) },
  );
  const marks = gathered.ownerExport?.mark(result) ?? [];
  const adds = ownerExportAdds(gathered.ownerExport);
  const warnings = [
    ...gathered.exportWarnings,
    ...fetched.warnings,
    ...result.warnings,
    ...marks,
    ...gathered.storeWarnings,
  ];
  const output: RecoveryOutput = {
    schemaVersion: 4,
    wallet: args.address,
    recoveredAt: deps.now().toISOString(),
    alephApiUrl: args.alephApi,
    channel: args.channel,
    complete: warnings.every((w) => !FAILURE_CODES.has(w.code)),
    encryptionKey: result.encryptionKey,
    stats: {
      ...result.stats,
      warnings: warnings.length,
      untrustedMessages: fetched.untrustedMessages,
      truncatedQueries: fetched.truncatedQueries,
      exportLinesRejected: rejectedLineCount(warnings),
      ...adds.stats,
    },
    projects: result.projects,
    deletedProjects: result.deletedProjects,
    ...adds.output,
    warnings,
  };
  writeRecoveryFile(args.output, JSON.stringify(output, null, 2) + "\n");
  for (const line of summarize(output, args.output)) deps.stderr(line);
  return { exitCode: output.complete ? 0 : 3, output };
}
