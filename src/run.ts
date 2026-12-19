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
import { endpointRefusal, originOf } from "./http.js";
import { DEFAULT_LOG, type LogCheck, checkAgainstLog } from "./log-check.js";
import { REGISTRY_KEYS, type RegistryKey } from "./log-proof.js";
import { orchestrate } from "./orchestrate.js";
import type { OrchestrateResult } from "./orchestrate.js";
import { type OwnerExportFile, isOwnerExport, readOwnerExport } from "./owner-export.js";
import type { Checkpoint } from "./owner-export-keys.js";
import { ownerExportGathered } from "./owner-export-source.js";
import type { OwnerExportRebuild } from "./owner-export-source.js";
import {
  type LogShown,
  type Newest,
  type OwnerExportCheck,
  ownerExportLimits,
  verifyOwnerExport,
} from "./owner-export-verify.js";
import { reconstruct } from "./reconstruct.js";
import { type AnchorReading, DEFAULT_SOLANA_RPC, readAnchor } from "./solana-anchor.js";
import { writeRecoveryFile } from "./write-output.js";
import type { MessageFetcher, RecoveryOutput, RecoveryWarning } from "./types.js";

/**
 * The failures of the check of an owner's export against the public log: the log holds something
 * of the owner's the file lacks, or is not the file's log. `LOG_UNCHECKED` is not one.
 */
export const LOG_FAILURE_CODES: ReadonlySet<string> = new Set([
  "LOG_MISMATCH",
  "EXPORT_ENTRY_MISSING",
  "EXPORT_RECORD_MISSING",
  "EXPORT_BEHIND_LOG",
]);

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
  ...LOG_FAILURE_CODES,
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
  /**
   * Leave check 7 of an owner's export and its check against the public log undone: no request
   * to Solana or to the log.
   */
  offline?: boolean;
  /** The public log an owner's export is checked against; `DEFAULT_LOG` when absent. */
  log?: string;
}

export interface RunDeps {
  fetchImpl: typeof fetch;
  stderr: (line: string) => void;
  now: () => Date;
  /**
   * The registry keys, with their dates, an owner's export is checked against; `REGISTRY_KEYS`
   * when absent. For tests and drills only, never a flag: a flag would let a stranger's
   * instructions swap the root of trust.
   */
  registry?: readonly RegistryKey[];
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
  /** An owner's export only: what its notice is chosen by once the run's warnings are known. */
  notice?: { newest: Newest; shown: LogShown | null };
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

/** What the check of an owner's export needs of the run's arguments. */
export type OwnerCheckArgs = Pick<RecoverArgs, "address" | "solanaRpc" | "offline" | "log">;

/** Prints a line of the check under the command's name. */
type Say = (line: string) => void;

/**
 * Check 7's reading as warnings: `ANCHOR_MISMATCH` (a failure) when a log key anchored the
 * checkpoint's size with another root; `ANCHOR_UNCHECKED` when the check was not done;
 * `ANCHOR_PARTLY_CHECKED` (not a failure) when the anchor was found but a key's walk stopped
 * before the end of its history, so a contrary anchor further back is not ruled out; none when
 * the anchor was found and every key was walked to the end. Each outcome is also said.
 */
function anchorWarnings(reading: AnchorReading, say: Say): RecoveryWarning[] {
  say(`Solana anchor: ${reading.detail}`);
  if (reading.result === "anchored") {
    return reading.whole ? [] : [{ code: "ANCHOR_PARTLY_CHECKED", detail: reading.detail }];
  }
  const code = reading.result === "mismatch" ? "ANCHOR_MISMATCH" : "ANCHOR_UNCHECKED";
  return [{ code, detail: reading.detail }];
}

/** The check against the public log, not made, as its warning; also said. */
function logNotMade(why: string, say: Say): RecoveryWarning {
  const detail = `The check against the public log was not made: ${why}`;
  say(`Public log: ${detail}`);
  return { code: "LOG_UNCHECKED", detail };
}

/** What the check against the public log found, as warnings; also said. */
function logWarnings(log: LogCheck, say: Say): RecoveryWarning[] {
  if (log.result === "unchecked") {
    const why = `${log.reason}. It found nothing wrong; what it would have shown is not known.`;
    return [logNotMade(why, say)];
  }
  if (log.result === "failed") {
    const codes = [...new Set(log.warnings.map((w) => w.code))].join(", ");
    say(`Public log: the check against it failed (${codes}).`);
    return log.warnings;
  }
  return [];
}

/** Both checks undone under `--offline`: check 7 and the one against the public log. */
function offlineWarnings(checkpoint: Checkpoint, say: Say): RecoveryWarning[] {
  const detail =
    "check 7 not done: --offline was given, so no Solana RPC was asked for the anchor of " +
    `the checkpoint at size ${checkpoint.size}.`;
  say(`Solana anchor: ${detail}`);
  const why = "--offline was given, so no request was sent to the log.";
  return [{ code: "ANCHOR_UNCHECKED", detail }, logNotMade(why, say)];
}

/** What an owner's export's checks found: checks 2 to 6, then check 7 and the log's. */
export type OwnerExportChecked = {
  verified: OwnerExportCheck;
  /** The warnings of check 7 and of the check against the public log, in that order. */
  added: RecoveryWarning[];
  /** The check against the public log and the RPC its anchor was read from; null when not made. */
  shown: LogShown | null;
};

/** The origin of the Solana RPC as the notice names it; the URL as given when it is refused. */
function rpcOrigin(rpcUrl: string): string {
  return endpointRefusal(rpcUrl, { query: true }) === null ? originOf(rpcUrl) : rpcUrl;
}

/**
 * Checks an owner's export: checks 2 to 6 (`verifyOwnerExport`), then, when its checkpoint and
 * key chain held, check 7 (`readAnchor`) and only after it the check against the public log
 * (`checkAgainstLog`), given the newest anchor check 7 saw: the log anchors a checkpoint before
 * it publishes it, so an anchor read after the log would run ahead of it. With `--offline` no
 * request is made and both are warned as not done; with an untrusted checkpoint neither is made.
 *
 * Args:
 *   file: The file as read.
 *   args: The wallet, the Solana RPC, the log, and whether to stay offline.
 *   deps: The run's requests, registry and stderr.
 *   tag: The command whose name prefixes each line said.
 *
 * Throws:
 *   ExportReadError when the header names another wallet.
 */
export async function checkOwnerExport(
  file: OwnerExportFile,
  args: OwnerCheckArgs,
  deps: RunDeps,
  tag: "recover" | "download",
): Promise<OwnerExportChecked> {
  const verified = verifyOwnerExport(file, args.address, deps.registry ?? REGISTRY_KEYS);
  const say: Say = (line) => deps.stderr(`[${tag}] ${line}`);
  const { checkpoint } = verified;
  if (checkpoint === null) {
    const why =
      "this file's own checkpoint could not be trusted, so the log has nothing to be held to.";
    return { verified, added: [logNotMade(why, say)], shown: null };
  }
  if (args.offline === true) {
    return { verified, added: offlineWarnings(checkpoint, say), shown: null };
  }
  const rpcUrl = args.solanaRpc ?? DEFAULT_SOLANA_RPC;
  const reading = await readAnchor({ ...checkpoint, rpcUrl, fetchImpl: deps.fetchImpl });
  const anchored = anchorWarnings(reading, say);
  const log = await checkAgainstLog({
    file,
    address: args.address,
    checkpoint: { size: checkpoint.size, root: checkpoint.root },
    genesisStart: file.genesis?.entry.start ?? "",
    keys: verified.keys,
    anchor: reading.newest,
    logUrl: args.log ?? DEFAULT_LOG,
    fetchImpl: deps.fetchImpl,
  });
  const shown = { log, rpc: rpcOrigin(rpcUrl) };
  return { verified, added: [...anchored, ...logWarnings(log, say)], shown };
}

/** What recover says of the check against the public log once it is made. */
function sayShown(shown: LogShown, args: RecoverArgs, deps: RunDeps): void {
  const { log } = shown;
  if (log.result === "checked") {
    const held = `which held ${log.head} entries`;
    deps.stderr(`[recover] Public log: checked against the public log at ${log.origin}, ${held}.`);
  }
  if (args.verbose) {
    const { requests, bytes } = log.fetched;
    const from = `from the public log at ${args.log ?? DEFAULT_LOG}`;
    deps.stderr(`[recover] Public log: ${requests} requests, ${bytes} bytes fetched ${from}`);
  }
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
    const { verified, added, shown } = await checkOwnerExport(file, args, deps, "recover");
    if (shown !== null) sayShown(shown, args, deps);
    if (args.verbose) {
      deps.stderr(`[recover] Checked ${verified.records.length} records of yours in the file`);
    }
    const gathered = await ownerExportGathered(verified, args, file);
    gathered.exportWarnings.push(...added);
    gathered.notice = { newest: verified.newest, shown };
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
 * An owner's export's notice once the run's warnings are known: the form that says what the
 * check against the public log showed only when that check passed and no warning of the run is a
 * failure; otherwise the notice `verifyOwnerExport` put first stays.
 */
function settleNotice(
  warnings: RecoveryWarning[],
  notice: { newest: Newest; shown: LogShown | null },
) {
  if (notice.shown?.log.result !== "checked") return;
  if (warnings.some((w) => FAILURE_CODES.has(w.code))) return;
  const at = warnings.findIndex((w) => w.code === "EXPORT_COMPLETENESS_UNPROVEN");
  if (at !== -1) warnings[at] = ownerExportLimits(notice.newest, notice.shown);
}

/**
 * Fetch (or read from `--from-export`), reconstruct and write the recovery file; exit 3 when
 * anything was lost or a check failed (an owner's export's against the public log included), 20
 * when the network API is unreachable, 21 when the export is unreadable.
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
  if (gathered.notice !== undefined) settleNotice(warnings, gathered.notice);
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
