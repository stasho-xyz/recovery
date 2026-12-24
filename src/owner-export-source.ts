import type { StoreResolver } from "./aleph-fetch.js";
import { groupAmendChains } from "./amend-chain.js";
import { orchestrate } from "./orchestrate.js";
import type { OrchestrateResult } from "./orchestrate.js";
import type { OwnerExportFile } from "./owner-export.js";
import type { OwnerExportCheck, VerifiedRecord } from "./owner-export-verify.js";
import type { ReconstructResult } from "./reconstruct.js";
import type { Gathered, RecoverArgs } from "./run.js";
import { byRecordOrder } from "./types.js";
import type { AlephMessage, ErasedItem, MessageFetcher, RecoveryWarning } from "./types.js";

/**
 * The records of an owner's export, checked by `verifyOwnerExport`, made ready for the replay
 * every source shares (spec 2026-12-16-owner-export § 6): put in the file's order, held to
 * today's sender checks by `orchestrate`, their private halves joined back, and what an erasure
 * took settled so that no older state is shown as the current one.
 */

/** The classes the replay reads; a record of any other class is counted and left out. */
const REPLAYED: ReadonlySet<string> = new Set([
  "permissions",
  "project",
  "deployment",
  "deployment-amend",
]);
/** Of the classes the replay does not read, those only the owner's own wallet may sign. */
const OWNER_SIGNED: ReadonlySet<string> = new Set(["export-reminder"]);
const DEPLOYMENT_CLASSES: ReadonlySet<string> = new Set(["deployment", "deployment-amend"]);

/** What the run adds to its output for an owner's export. */
export interface OwnerExportRebuild {
  erased: ErasedItem[];
  otherClassRecords: number;
  /**
   * Marks `supersededByErased` on every project and deployment a record erased whole may have
   * changed; answers the one warning that says how many, or none.
   */
  mark(result: ReconstructResult): RecoveryWarning[];
}

type Content = Record<string, unknown>;

function isRecord(value: unknown): value is Content {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** A record and the message the replay reads for it, its `order` and channel set. */
type Placed = { record: VerifiedRecord; message: AlephMessage };

/** Each log record's position, by the line it was read from (`VerifiedRecord.order`). */
function positionsByLine(file: OwnerExportFile): Map<number, number> {
  return new Map(file.entries.map((line) => [line.line, line.pos]));
}

function signedTime(record: VerifiedRecord): number {
  const time = record.message.content.time;
  return typeof time === "number" && Number.isFinite(time) ? time : Number.NEGATIVE_INFINITY;
}

/** Records from before genesis by signed time, ties by line; never after a record of the log. */
function byTimeThenLine(a: VerifiedRecord, b: VerifiedRecord): number {
  const [ta, tb] = [signedTime(a), signedTime(b)];
  if (ta !== tb) return ta < tb ? -1 : 1;
  return a.order - b.order;
}

/**
 * The file's order: every record from before genesis, by signed time with ties
 * by line, then every record of the log by position. `time` never orders a log record.
 */
function inFileOrder(records: readonly VerifiedRecord[], positions: Map<number, number>) {
  const posOf = (r: VerifiedRecord) => positions.get(r.order) ?? Number.MAX_SAFE_INTEGER;
  const exported = records.filter((r) => r.source === "export").sort(byTimeThenLine);
  const logged = records.filter((r) => r.source === "log").sort((a, b) => posOf(a) - posOf(b));
  return [...exported, ...logged];
}

/**
 * Each record once, at its last place in the file's order. `orchestrate`'s merge keeps the first
 * copy of a hash it meets; handed one copy, it cannot keep one the order does not rank.
 * `verifyOwnerExport` already refuses a second place, so this holds the merge to the order
 * whatever a later caller hands it.
 */
function oncePerRecord(records: readonly VerifiedRecord[]): VerifiedRecord[] {
  const last = new Map<string, number>();
  records.forEach((r, at) => last.set(r.message.item_hash, at));
  return records.filter((r, at) => last.get(r.message.item_hash) === at);
}

/** The messages a CCN holding exactly `messages` would answer each of `orchestrate`'s queries. */
function fileFetcher(messages: readonly AlephMessage[]): MessageFetcher {
  return ({ messageType, addresses }) => {
    const senders = new Set(addresses.map((a) => a.toLowerCase()));
    const answered = messages.filter(
      (m) => m.type === messageType && senders.has(m.sender.toLowerCase()),
    );
    return Promise.resolve({ messages: answered, truncated: null });
  };
}

/**
 * `fetched` with every record its queries never asked for refused: a record no query names is
 * signed by neither the wallet nor a sender it authorized, and a CCN would not have listed it.
 */
function refuseUnasked(fetched: OrchestrateResult, all: readonly AlephMessage[]) {
  const seen = new Set([...fetched.aggregates, ...fetched.posts].map((m) => m.item_hash));
  for (const w of fetched.warnings) if (w.messageHash !== undefined) seen.add(w.messageHash);
  const refused: RecoveryWarning[] = [];
  for (const m of all) {
    if (seen.has(m.item_hash)) continue;
    seen.add(m.item_hash);
    const detail = `${m.item_hash}: sender ${m.sender} is not the wallet or a sender it authorized`;
    refused.push({ code: "UNTRUSTED_MESSAGE", detail, messageHash: m.item_hash });
  }
  return {
    ...fetched,
    warnings: [...fetched.warnings, ...refused],
    untrustedMessages: fetched.untrustedMessages + refused.length,
  };
}

/** The records of an `OWNER_SIGNED` class that another key than the wallet's signed, refused. */
function refuseNotOwners(placed: readonly Placed[], address: string): RecoveryWarning[] {
  const wallet = address.toLowerCase();
  const refused = placed.filter(
    ({ record, message }) =>
      OWNER_SIGNED.has(record.class) && message.sender.toLowerCase() !== wallet,
  );
  return refused.map(({ record, message: { item_hash, sender } }) => ({
    code: "UNTRUSTED_MESSAGE",
    detail: `${item_hash}: sender ${sender} is not the wallet, which alone signs ${record.class}`,
    messageHash: item_hash,
  }));
}

/** `holder` with its named attachment put back as `encrypted`, when the file holds its bytes. */
function joinedHalf(holder: unknown, attachments: ReadonlyMap<string, Uint8Array>): unknown {
  if (!isRecord(holder) || typeof holder["attachment"] !== "string") return holder;
  const bytes = attachments.get(holder["attachment"]);
  if (bytes === undefined) return holder;
  let encrypted: unknown;
  try {
    encrypted = JSON.parse(Buffer.from(bytes).toString("utf8"));
  } catch {
    return holder;
  }
  const { attachment: _named, ...rest } = holder;
  return { ...rest, encrypted };
}

/**
 * `message` with its private halves joined after `orchestrate`, since `filterTrusted` reads the
 * content again from the signed bytes: `attachment` in each project of a project record, or in
 * a deployment's content, becomes `encrypted`.
 */
function joined(message: AlephMessage, record: VerifiedRecord | undefined): AlephMessage {
  if (record === undefined || record.attachments.size === 0) return message;
  const inner = message.content.content;
  const content =
    message.content.key === "projects"
      ? Object.fromEntries(
          Object.entries(inner).map(([id, e]) => [id, joinedHalf(e, record.attachments)]),
        )
      : (joinedHalf(inner, record.attachments) as Content);
  return { ...message, content: { ...message.content, content } };
}

/** What settling the erasures yields beside the messages it keeps. */
type Settled = { erased: ErasedItem[]; warnings: RecoveryWarning[] };

function namesAttachment(entry: unknown): boolean {
  return isRecord(entry) && typeof entry["attachment"] === "string";
}

/** The newest message of each key `keysOf` gives, in record order. */
function newestBy(messages: readonly AlephMessage[], keysOf: (m: AlephMessage) => string[]) {
  const newest = new Map<string, AlephMessage>();
  for (const m of [...messages].sort(byRecordOrder)) {
    for (const key of keysOf(m)) newest.set(key, m);
  }
  return newest;
}

const projectIds = (m: AlephMessage): string[] =>
  m.content.key === "projects" ? Object.keys(m.content.content) : [];

/**
 * Erasures, for projects: a project whose newest record lost its private half is reported
 * erased and every record of it is dropped; an older record that lost it is dropped for that
 * project only, its later state kept. Entries that named no attachment are kept.
 */
function settleProjects(aggs: AlephMessage[], erased: Set<string>, out: Settled) {
  const newest = newestBy(aggs, projectIds);
  const gone = new Set<string>();
  for (const m of aggs.filter((a) => erased.has(a.item_hash) && a.content.key === "projects")) {
    for (const [id, entry] of Object.entries(m.content.content)) {
      if (!namesAttachment(entry)) continue;
      if (newest.get(id) === m) {
        gone.add(id);
        out.erased.push({ kind: "project", id, messageHash: m.item_hash });
      }
      out.warnings.push(erasedHalf("project", id, m.item_hash, newest.get(id) === m));
    }
  }
  return aggs.map((m) => {
    if (m.content.key !== "projects") return m;
    const kept = Object.entries(m.content.content).filter(
      ([id, entry]) => !gone.has(id) && !(erased.has(m.item_hash) && namesAttachment(entry)),
    );
    return { ...m, content: { ...m.content, content: Object.fromEntries(kept) } };
  });
}

function erasedHalf(kind: string, id: string, hash: string, newest: boolean): RecoveryWarning {
  const detail = newest
    ? `${kind} ${id}: an erasure took the private half of its newest record; it is reported ` +
      "erased, and no older state of it is shown"
    : `${kind} ${id}: an erasure took the private half of an older record of it; a later ` +
      "record holds its current state";
  return { code: "RECORD_ERASED", detail, messageHash: hash };
}

function deploymentIdOf(m: AlephMessage): string[] {
  const id = m.content.content["deploymentId"];
  return typeof id === "string" ? [id] : [];
}

/**
 * Erasures, for deployments: when the record the chain walk ends on, or the chain's newest
 * record, lost its private half, the deployment is reported erased and its every record dropped.
 * An older record that lost it stays, since the walk passes through it and reads only the end.
 */
function settleDeployments(posts: AlephMessage[], erased: Set<string>, out: Settled) {
  const newest = newestBy(posts, deploymentIdOf);
  const gone = new Set<string>();
  for (const [id, leaf] of groupAmendChains(posts)) {
    const last = newest.get(id) ?? leaf;
    const hit = [leaf, last].find((m) => erased.has(m.item_hash));
    if (hit === undefined) continue;
    gone.add(id);
    out.erased.push({ kind: "deployment", id, messageHash: hit.item_hash });
  }
  for (const m of posts.filter((p) => erased.has(p.item_hash))) {
    const [id = "(no id)"] = deploymentIdOf(m);
    out.warnings.push(erasedHalf("deployment", id, m.item_hash, gone.has(id)));
  }
  return posts.filter((m) => !deploymentIdOf(m).some((id) => gone.has(id)));
}

/** The newest position among the records erased whole of `classes`, or null. */
function lastErasure(check: OwnerExportCheck, classes: (cls: string) => boolean): number | null {
  let last: number | null = null;
  for (const { pos, class: cls } of check.erasedWhole) {
    if (pos === null || cls === null || !classes(cls)) continue;
    last = Math.max(last ?? pos, pos);
  }
  return last;
}

function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}

/** Where a record lies against an erasure: before it, unless the log put it later. */
type Before = (m: AlephMessage | undefined, erasure: number | null) => boolean;

/**
 * A record erased whole names no project or deployment (`ErasedWhole.ref` is always null), so
 * every one whose newest record lies before a record of its class erased whole is marked, and
 * still written: an older state is never shown as surely the current one.
 */
function marker(check: OwnerExportCheck, logPos: Map<string, number>, kept: AlephMessage[]) {
  const projects = newestBy(kept, projectIds);
  const chains = newestBy(kept, deploymentIdOf);
  const projectErasure = lastErasure(check, (cls) => cls === "project");
  const deploymentErasure = lastErasure(check, (cls) => DEPLOYMENT_CLASSES.has(cls));
  const before: Before = (m, erasure) =>
    m !== undefined && erasure !== null && (logPos.get(m.item_hash) ?? -1) < erasure;
  return (result: ReconstructResult): RecoveryWarning[] => {
    let [p, d] = [0, 0];
    for (const project of [...result.projects, ...result.deletedProjects]) {
      if (before(projects.get(project.id), projectErasure)) {
        project.supersededByErased = true;
        p += 1;
      }
      for (const dep of project.deployments) {
        if (!before(chains.get(dep.id), deploymentErasure)) continue;
        dep.supersededByErased = true;
        d += 1;
      }
    }
    if (p + d === 0) return [];
    const counts = [p > 0 ? plural(p, "project") : "", d > 0 ? plural(d, "deployment") : ""];
    const detail =
      `${counts.filter(Boolean).join(" and ")} may be older than shown: a record of theirs ` +
      "could be among those erased whole after their newest record, and an erased record does " +
      "not say what it was about. Each is marked supersededByErased.";
    return [{ code: "ERASURE_MAY_SUPERSEDE", detail }];
  };
}

/** STORE lookups answered from the signed record itself (spec § 4.4); no request is made. */
const FROM_RECORD: StoreResolver = {
  lookup: () => Promise.resolve({ kind: "from-record" }),
  findProcessedByContentHash: () => Promise.resolve(null),
};

/**
 * The records of a checked owner's export, gathered for `reconstruct` beside `gatherExport`.
 *
 * Args:
 *   verified: What `verifyOwnerExport` answered for the file.
 *   args: The run's arguments; every record is placed on `args.channel`.
 *   file: The file as read, for the position of each log record.
 *
 * Returns:
 *   The trusted messages in the file's order with their halves joined, the check's warnings and
 *   what settling the erasures found, a store resolver that answers `from-record`, and
 *   `ownerExport`: the erased items, the count of records of other classes, and the marks.
 */
export async function ownerExportGathered(
  verified: OwnerExportCheck,
  args: RecoverArgs,
  file: OwnerExportFile,
): Promise<Gathered> {
  const positions = positionsByLine(file);
  const ordered = oncePerRecord(inFileOrder(verified.records, positions));
  const placed: Placed[] = ordered.map((record, order) => ({
    record,
    message: { ...record.message, channel: args.channel, order },
  }));
  const replayed = placed.filter((p) => REPLAYED.has(p.record.class)).map((p) => p.message);
  const asked = await orchestrate({ fetcher: fileFetcher(replayed) }, args.address);
  const fetched = refuseUnasked(asked, replayed);
  const notOwners = refuseNotOwners(placed, args.address);
  const byHash = new Map(placed.map((p) => [p.message.item_hash, p.record]));
  const erasedHalves = new Set(
    placed.filter((p) => p.record.erased === "attachment").map((p) => p.message.item_hash),
  );
  const settled: Settled = { erased: [], warnings: [] };
  const join = (m: AlephMessage) => joined(m, byHash.get(m.item_hash));
  const aggregates = settleProjects(fetched.aggregates.map(join), erasedHalves, settled);
  const posts = settleDeployments(fetched.posts.map(join), erasedHalves, settled);
  const logPos = new Map<string, number>();
  for (const { record, message } of placed) {
    const pos = record.source === "log" ? positions.get(record.order) : undefined;
    if (pos !== undefined) logPos.set(message.item_hash, pos);
  }
  return {
    fetched: {
      ...fetched,
      aggregates,
      posts,
      warnings: [...fetched.warnings, ...notOwners],
      untrustedMessages: fetched.untrustedMessages + notOwners.length,
    },
    stores: FROM_RECORD,
    exportWarnings: [...verified.warnings, ...settled.warnings],
    storeWarnings: [],
    ownerExport: {
      erased: settled.erased,
      otherClassRecords: placed.length - replayed.length - notOwners.length,
      mark: marker(verified, logPos, [...aggregates, ...posts]),
    },
  };
}
