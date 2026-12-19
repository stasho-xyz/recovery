import {
  chmodSync,
  closeSync,
  constants,
  copyFileSync,
  linkSync,
  lstatSync,
  openSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { Wallet } from "ethers";
import { ExportReadError } from "./export-source.js";
import { endpointRefusal, originOf, readCapped, under } from "./http.js";
import { MAX_EXPORT_BYTES, type OwnerExportFile, readOwnerExport } from "./owner-export.js";
import type { RunDeps } from "./run.js";

/**
 * The `download` command (spec 2026-12-16-owner-export § 6): fetches the owner's export from
 * Stasho with a read header the wallet key signs on the owner's machine. The key is never sent.
 */

/** The API asked when the owner names none. */
export const DEFAULT_API = "https://api.stasho.xyz";
/** The header the backend proves a wallet with (`apps/backend/src/middleware/wallet-proof.ts`). */
const WALLET_AUTH_HEADER = "x-stasho-wallet-auth";
/** Longer than the backend lets one download run (10 minutes), so the server ends it first. */
const DOWNLOAD_TIMEOUT_MS = 15 * 60_000;
/** The most of a refusal's body read, to name its reason. */
const MAX_REFUSAL_BYTES = 4096;
const ADDRESS = /^0x[0-9a-fA-F]{40}$/;
const SECONDS = /^[0-9]{1,6}$/;

/** What `download` is given. */
export type DownloadArgs = { address: string; output: string; api: string };

/** A download that was refused or did not finish; the message is the line the owner reads. */
class DownloadError extends Error {}

function codeOf(err: unknown): string | undefined {
  return (err as NodeJS.ErrnoException).code;
}

/** Why a path cannot be looked at, in plain words. */
function unusable(err: unknown): string {
  switch (codeOf(err)) {
    case "ENOTDIR":
      return "a part of its path is a file, not a directory";
    case "EACCES":
      return "this account may not look there";
    default:
      return (err as Error).message;
  }
}

/**
 * Why `--output` or its `.part` cannot be used, or null: anything already at either path, a
 * link that leads nowhere included, or a path that cannot be looked at.
 */
function pathRefusal(output: string): string | null {
  const part = `${output}.part`;
  const checks: Array<[string, string]> = [
    [output, `${output} already exists: name another --output, or move that file away`],
    [
      part,
      `${part} already exists, perhaps left by a download that was stopped: move it away or ` +
        "delete it, then run again",
    ],
  ];
  for (const [path, taken] of checks) {
    try {
      if (lstatSync(path, { throwIfNoEntry: false }) !== undefined) return taken;
    } catch (err) {
      return `--output ${output} cannot be used: ${unusable(err)}`;
    }
  }
  return null;
}

/** Why the download cannot start, or null: each is checked before any request. */
function refusalBefore(args: DownloadArgs, userPrivKey: Buffer): string | null {
  const refused = endpointRefusal(args.api, { query: false });
  if (refused !== null) return `--api is refused: ${refused}`;
  if (!ADDRESS.test(args.address)) return "--address is not 0x and 40 hex characters";
  const own = new Wallet(`0x${userPrivKey.toString("hex")}`).address;
  if (own.toLowerCase() !== args.address.toLowerCase()) {
    return `the wallet key derives to ${own}, not ${args.address}`;
  }
  return pathRefusal(args.output);
}

/** The header `headerWallet` accepts: `<address>.<unix ms>.<personal_sign over the text>`. */
async function walletAuth(address: string, userPrivKey: Buffer, ms: number): Promise<string> {
  const wallet = new Wallet(`0x${userPrivKey.toString("hex")}`);
  const signature = await wallet.signMessage(`stasho-records:1:read:${address}:${ms}`);
  return `${address}.${ms}.${signature}`;
}

const BUSY: Readonly<Record<string, string>> = {
  "export-running": "a download of this wallet's export is already running",
  "exports-busy": "Stasho is serving as many exports as it serves at once",
  "export-limit": "this wallet has used its export time for the hour",
};

/** The reason a 429 gives, from its `{"error": …}`, and when to try again. */
async function busyReason(response: Response): Promise<string> {
  let code: unknown = null;
  try {
    const body: unknown = JSON.parse((await readCapped(response, MAX_REFUSAL_BYTES)).toString());
    if (typeof body === "object" && body !== null) {
      code = (body as Record<string, unknown>)["error"];
    }
  } catch {
    code = null;
  }
  const why = (typeof code === "string" ? BUSY[code] : undefined) ?? "too many requests";
  const after = response.headers.get("retry-after") ?? "";
  const when = SECONDS.test(after) ? `in ${Number(after)} seconds` : "later";
  return `Stasho refused the download (429): ${why}. Try again ${when}`;
}

/** The line that says why Stasho refused the download. */
async function refusalOf(response: Response): Promise<string> {
  if (response.status === 429) return busyReason(response);
  await response.body?.cancel();
  if (response.status === 401) {
    return (
      "Stasho refused the wallet signature (401). The signed time must lie within 5 minutes " +
      "of Stasho's clock: check this computer's clock"
    );
  }
  if (response.status === 503) {
    return "Stasho cannot make your export now (503). Try again later";
  }
  return `Stasho answered HTTP ${response.status}`;
}

async function request(args: DownloadArgs, userPrivKey: Buffer, deps: RunDeps) {
  const address = args.address.toLowerCase();
  const auth = await walletAuth(address, userPrivKey, deps.now().getTime());
  const url = under(args.api, "api/owner-export");
  let response: Response;
  try {
    response = await deps.fetchImpl(url, {
      method: "GET",
      headers: { [WALLET_AUTH_HEADER]: auth },
      signal: AbortSignal.timeout(DOWNLOAD_TIMEOUT_MS),
      redirect: "error",
    });
  } catch (err) {
    throw new DownloadError(`could not reach ${originOf(args.api)}: ${(err as Error).message}`);
  }
  if (response.status !== 200) throw new DownloadError(await refusalOf(response));
  return response;
}

/** Streams the answer's body into the open file `fd`; answers the bytes written. */
async function save(response: Response, fd: number): Promise<number> {
  const body = response.body;
  if (body === null) throw new DownloadError("Stasho's answer has no body");
  let bytes = 0;
  try {
    for await (const chunk of body) {
      bytes += chunk.length;
      if (bytes > MAX_EXPORT_BYTES) {
        throw new DownloadError(`the file is over ${MAX_EXPORT_BYTES} bytes, more than an export`);
      }
      writeFileSync(fd, chunk);
    }
  } catch (err) {
    if (err instanceof DownloadError) throw err;
    const why = (err as Error).message;
    throw new DownloadError(`the download broke off after ${bytes} bytes: ${why}`);
  }
  return bytes;
}

/** The request, its body written into `fd`, which is closed whatever happens. */
async function fetchInto(fd: number, args: DownloadArgs, userPrivKey: Buffer, deps: RunDeps) {
  try {
    return await save(await request(args, userPrivKey, deps), fd);
  } finally {
    closeSync(fd);
  }
}

/** Mode 600 on a copy, which some filesystems do not keep; one that cannot hold it is said. */
function keepPrivate(output: string, deps: RunDeps): void {
  try {
    chmodSync(output, 0o600);
  } catch (err) {
    deps.stderr(`[download] ${output}: its mode could not be set to 600 (${unusable(err)})`);
  }
}

/**
 * Puts `part` at `output` without ever replacing a file there: a hard link, else (a filesystem
 * without hard links, such as FAT or exFAT) a copy that fails if `output` exists. Null when
 * done, else why not.
 */
function putInPlace(part: string, output: string, deps: RunDeps): string | null {
  const appeared = `${output} appeared while the download ran, and was left as it is`;
  try {
    linkSync(part, output);
    return null;
  } catch (err) {
    if (codeOf(err) === "EEXIST") return appeared;
  }
  try {
    copyFileSync(part, output, constants.COPYFILE_EXCL);
  } catch (err) {
    if (codeOf(err) === "EEXIST") return appeared;
    return `the file could not be put at ${output} (${(err as Error).message})`;
  }
  keepPrivate(output, deps);
  return null;
}

/**
 * Puts the checked file `part` at `output` (`putInPlace`), then removes the `.part` name. When
 * it cannot be put there, the whole, checked file stays at `part` and the line says so.
 */
function place(part: string, output: string, bytes: number, deps: RunDeps): { exitCode: 0 | 22 } {
  const why = putInPlace(part, output, deps);
  if (why !== null) {
    deps.stderr(
      `error: download: ${why}. Your whole, checked export is at ${part}: move it where ` +
        "you want it.",
    );
    return { exitCode: 22 };
  }
  try {
    unlinkSync(part);
  } catch (err) {
    deps.stderr(`[download] ${part} could not be removed (${(err as Error).message})`);
  }
  deps.stderr(`[download] Wrote your export, ${bytes} bytes, to ${output}`);
  return { exitCode: 0 };
}

function failed(deps: RunDeps, why: string): { exitCode: 22 } {
  deps.stderr(`error: download: ${why}`);
  return { exitCode: 22 };
}

async function readSaved(part: string): Promise<OwnerExportFile> {
  try {
    return await readOwnerExport(part);
  } catch (err) {
    if (!(err instanceof ExportReadError)) throw err;
    throw new DownloadError(`the file Stasho sent cannot be read: ${err.message}`);
  }
}

/** Throws unless `part` is an owner's export of `address` whose `end` line fits (check 1). */
async function checkWhole(part: string, address: string): Promise<void> {
  const { problems, header } = await readSaved(part);
  const cut = problems.find((p) => p.code === "EXPORT_TRUNCATED");
  if (cut !== undefined) throw new DownloadError(`${cut.detail}. Try again`);
  if (header.owner !== null && header.owner !== address) {
    throw new DownloadError(`the file Stasho sent is made for ${header.owner}, not ${address}`);
  }
}

/**
 * Downloads the wallet's export to `args.output`: `GET <api>/api/owner-export` (the base's own
 * path kept) with the header `x-stasho-wallet-auth: <address>.<unix ms>.<signature>`, an
 * EIP-191 `personal_sign` by the wallet key over
 * `stasho-records:1:read:<address in lower case>:<unix ms>`. The key signs here and is never
 * sent. The body streams to `<output>.part`, created new (mode 600, never through a link), is
 * read as an owner's export, and is put at `<output>` only when its `end` line fits.
 *
 * Refused before any request: an `--api` that is not https (localhost apart) or carries a user
 * name, password, query or fragment; an address that is not the key's own; anything already at
 * `--output` or `<output>.part`; a `.part` that cannot be created. Every refusal and every
 * unfinished download prints one line, leaves nothing at `<output>`, and removes only the
 * `.part` this run created. When something appeared at `<output>` during the download, the
 * whole, checked file is kept at `<output>.part` and the line says so.
 *
 * Returns:
 *   Exit 0 when the file is written, 22 otherwise.
 */
export async function runDownload(
  args: DownloadArgs,
  userPrivKey: Buffer,
  deps: RunDeps,
): Promise<{ exitCode: 0 | 22 }> {
  const refusal = refusalBefore(args, userPrivKey);
  if (refusal !== null) return failed(deps, `${refusal}. Nothing was written.`);
  const part = `${args.output}.part`;
  let fd: number;
  try {
    fd = openSync(part, "wx", 0o600);
  } catch (err) {
    return failed(deps, `cannot create ${part}: ${(err as Error).message}. No request was made.`);
  }
  let bytes: number;
  try {
    bytes = await fetchInto(fd, args, userPrivKey, deps);
    await checkWhole(part, args.address.toLowerCase());
  } catch (err) {
    rmSync(part, { force: true });
    return failed(deps, `${(err as Error).message}. Nothing was written.`);
  }
  return place(part, args.output, bytes, deps);
}
