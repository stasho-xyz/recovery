#!/usr/bin/env node
import { Wallet } from "ethers";
import { runBundle } from "./bundle.js";
import { DEFAULT_API, runDownload } from "./download.js";
import { endpointRefusal } from "./http.js";
import { DEFAULT_LOG } from "./log-check.js";
import { runRecover } from "./run.js";
import type { RunDeps } from "./run.js";
import { DEFAULT_SOLANA_RPC } from "./solana-anchor.js";
import { DEFAULT_CHANNEL } from "./types.js";

interface CliArgs {
  address: string;
  output: string;
  channel: string;
  alephApi: string;
  verbose: boolean;
  stdin: boolean;
  fromExport?: string;
  solanaRpc: string;
  offline: boolean;
  log: string;
}

const DEFAULTS = {
  channel: DEFAULT_CHANNEL,
  alephApi: "https://api.aleph.im",
  solanaRpc: DEFAULT_SOLANA_RPC,
  api: DEFAULT_API,
  log: DEFAULT_LOG,
} as const;

// Exit codes — documented so users can script around them.
const EXIT = {
  OK: 0,
  MISSING_REQUIRED_ARG: 2,
  MISSING_PRIVATE_KEY: 10,
  INVALID_PRIVATE_KEY: 11,
  ADDRESS_MISMATCH: 12,
  INCOMPLETE: 3,
  ALEPH_API_UNREACHABLE: 20,
  EXPORT_UNREADABLE: 21,
  DOWNLOAD_FAILED: 22,
  LOG_CHECK_FAILED: 23,
  BUNDLE_HASH_MISMATCH: 30,
  ENCRYPTION_KEY_MISMATCH: 31,
  BUNDLE_INPUT_INVALID: 32,
  BUNDLE_UNDECRYPTABLE: 33,
  UNEXPECTED: 99,
} as const;

type ValueFlag = "address" | "output" | "channel" | "alephApi" | "fromExport" | "solanaRpc" | "log";

const VALUE_FLAGS: Readonly<Record<string, ValueFlag>> = {
  "--address": "address",
  "--output": "output",
  "--channel": "channel",
  "--aleph-api": "alephApi",
  "--from-export": "fromExport",
  "--solana-rpc": "solanaRpc",
  "--log": "log",
};

const BOOLEAN_FLAGS: Readonly<Record<string, "verbose" | "stdin" | "offline">> = {
  "--verbose": "verbose",
  "--stdin": "stdin",
  "--offline": "offline",
};

/** Prints the usage and exits 0 when `a` asks for help. */
function exitOnHelp(a: string): void {
  if (a === "--help" || a === "-h") {
    printUsage();
    process.exit(EXIT.OK);
  }
}

/** A command's flags: the field each value flag sets, and the field each switch turns on. */
type FlagTable<A> = {
  command: string;
  values: Readonly<Record<string, keyof A>>;
  switches: Readonly<Record<string, keyof A>>;
};

/**
 * Reads `argv` into `args` by `table`, skipping a bare `--` wherever it stands between flags.
 * Any other argument the command does not know, a `--flag=value` form or a stray word included,
 * and a value flag with no value after it, is exit 2 with the usage before any request: an
 * ignored argument would make the run one that was not asked for.
 */
function readFlags<A extends object>(args: A, argv: readonly string[], table: FlagTable<A>) {
  const fields = args as Record<keyof A, unknown>;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] ?? "";
    if (a === "--") continue;
    const value = flagIn(table.values, a);
    const on = flagIn(table.switches, a);
    if (value !== undefined) fields[value] = argv[++i] ?? refuseMissing(table.command, a);
    else if (on !== undefined) fields[on] = true;
    else refuseArgument(table.command, a);
  }
}

/** The field `map` names for the argument `a`, from its own keys only, or undefined. */
function flagIn<F>(map: Readonly<Record<string, F>>, a: string): F | undefined {
  return Object.hasOwn(map, a) ? map[a] : undefined;
}

function refuseMissing(command: string, flag: string): never {
  process.stderr.write(`error: ${command}: ${flag} needs a value\n`);
  printUsage();
  return process.exit(EXIT.MISSING_REQUIRED_ARG);
}

function refuseArgument(command: string, a: string): never {
  exitOnHelp(a);
  process.stderr.write(`error: ${command}: unknown argument ${JSON.stringify(a)}\n`);
  printUsage();
  return process.exit(EXIT.MISSING_REQUIRED_ARG);
}

const RECOVER_FLAGS: FlagTable<CliArgs> = {
  command: "recover",
  values: VALUE_FLAGS,
  switches: BOOLEAN_FLAGS,
};

/**
 * Exits 2 before any request when `--solana-rpc` or `--log` is refused: https unless on
 * localhost, no user name, password or fragment, and no query in the log's address.
 */
function refuseEndpoints(args: { solanaRpc: string; log: string }): void {
  const refusals: Array<[string, string | null]> = [
    ["--solana-rpc", endpointRefusal(args.solanaRpc, { query: true })],
    ["--log", endpointRefusal(args.log, { query: false })],
  ];
  for (const [flag, refused] of refusals) {
    if (refused === null) continue;
    process.stderr.write(`error: ${flag} is refused: ${refused}\n`);
    process.exit(EXIT.MISSING_REQUIRED_ARG);
  }
}

function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = {
    address: "",
    output: "",
    channel: DEFAULTS.channel,
    alephApi: DEFAULTS.alephApi,
    verbose: false,
    stdin: false,
    solanaRpc: DEFAULTS.solanaRpc,
    offline: false,
    log: DEFAULTS.log,
  };
  readFlags(args, argv, RECOVER_FLAGS);
  if (!args.address || !args.output || args.fromExport === "") {
    printUsage();
    process.exit(EXIT.MISSING_REQUIRED_ARG);
  }
  refuseEndpoints(args);
  return args;
}

function printUsage(): void {
  process.stderr.write(
    `Usage: npm run recover -- [recover] --address 0x... --output ./out.json [options]
       npm run recover -- bundle --from ./out.json --deployment ID --output ./bundle.tar.gz [options]
       npm run recover -- download --address 0x... --output ./export.ndjson [options]

Read the key so it stays out of your shell history and your later commands:
  ( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
    npm run recover -- --address 0x... --output ./out.json )

Required:
  --address ADDR   Ethereum address whose data to recover
  --output PATH    Path to write the recovery JSON

Options:
  --channel NAME   Storage channel (default: ${DEFAULTS.channel})
  --aleph-api URL  Network HTTP API URL (default: ${DEFAULTS.alephApi})
  --from-export PATH  Read messages from an export file or directory instead of the network API
  --solana-rpc URL Solana RPC that check 7 of an owner's export asks for its anchor; the check
                   rests on this RPC's answer (default: ${DEFAULTS.solanaRpc})
  --log URL        Public log an owner's export is checked against, https unless on localhost,
                   no query (default: ${DEFAULTS.log})
  --offline        Leave check 7 and the check against the log undone: no request to either
  --verbose        Print progress to stderr
  --stdin          Read USER_PRIVATE_KEY from stdin instead of env
  --help, -h       Print this help

bundle options:
  --from PATH        Recovery JSON written by recover
  --deployment ID    Deployment to rebuild
  --output PATH      Path to write the bundle (.tar.gz)
  --aleph-api URL, --verbose, --stdin as above

download options (your owner's export; the key signs the request here and is never sent):
  --address ADDR     The wallet the key belongs to
  --output PATH      Where to write the file; it and <output>.part must not exist yet
  --api URL          Stasho API, https unless on localhost (default: ${DEFAULTS.api})
  --solana-rpc URL, --log URL, --offline, --stdin as above: the file written is then
                     checked as recover --from-export checks it

Environment:
  USER_PRIVATE_KEY  Hex-encoded wallet private key (0x-prefixed or not).
                    Required unless --stdin is set.

Exit codes:
  0   Complete: every record was recovered
  2   Missing required argument, a flag with no value after it, an argument recover or
      download does not know (a --flag=value form included), or a --solana-rpc or --log
      that is refused (not https off localhost, a user name, password or fragment; a
      query in --log)
  3   Incomplete: the file is written, but some records were lost or a check failed (a
      record's, the anchor's on Solana, or the public log's, which may be another log
      than this file's); the warnings say which
  10  Private key not provided
  11  Private key is not 32 bytes of hex
  12  Derived address does not match --address
  20  Network API unreachable
  21  The export file or directory cannot be read
  22  download: refused or not finished; nothing is left at --output (a whole file that
      could not be put there stays at <output>.part, and the message says so)
  23  download: the file is written and kept at --output, but a check of it failed (its
      own checks, the anchor on Solana, or the public log, which may hold something of
      yours that it lacks); the message names each
  30  bundle: fetched bytes do not match the recorded bundleHash
  31  bundle: this key does not derive the recovery file's encryption key
  32  bundle: deployment not found, no bundleHash or cid, or not a recovery file
  33  bundle: not a stasho-bundle envelope, or it cannot be decrypted
  99  Unexpected error
`,
  );
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks).toString("utf8").trim();
}

function runDeps(): RunDeps {
  return {
    fetchImpl: fetch,
    stderr: (line) => process.stderr.write(`${line}\n`),
    now: () => new Date(),
  };
}

async function recover(args: CliArgs, userPrivKey: Buffer): Promise<number> {
  const { exitCode } = await runRecover(args, userPrivKey, runDeps());
  return exitCode;
}

interface BundleCliArgs {
  from: string;
  deployment: string;
  output: string;
  alephApi: string;
  verbose: boolean;
  stdin: boolean;
}

function parseBundleArgs(argv: string[]): BundleCliArgs {
  const args: BundleCliArgs = {
    from: "",
    deployment: "",
    output: "",
    alephApi: "",
    verbose: false,
    stdin: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--from") args.from = argv[++i] ?? "";
    else if (a === "--deployment") args.deployment = argv[++i] ?? "";
    else if (a === "--output") args.output = argv[++i] ?? "";
    else if (a === "--aleph-api") args.alephApi = argv[++i] ?? "";
    else if (a === "--verbose") args.verbose = true;
    else if (a === "--stdin") args.stdin = true;
    else if (a === "--help" || a === "-h") {
      printUsage();
      process.exit(EXIT.OK);
    }
  }
  if (!args.from || !args.deployment || !args.output) {
    printUsage();
    process.exit(EXIT.MISSING_REQUIRED_ARG);
  }
  return args;
}

interface DownloadCliArgs {
  address: string;
  output: string;
  api: string;
  stdin: boolean;
  solanaRpc: string;
  offline: boolean;
  log: string;
}

const DOWNLOAD_FLAGS: FlagTable<DownloadCliArgs> = {
  command: "download",
  values: {
    "--address": "address",
    "--output": "output",
    "--api": "api",
    "--solana-rpc": "solanaRpc",
    "--log": "log",
  },
  switches: { "--stdin": "stdin", "--offline": "offline" },
};

/** The download's arguments (`readFlags`: an ignored `--api=…` would ask the default API). */
function parseDownloadArgs(argv: string[]): DownloadCliArgs {
  const args: DownloadCliArgs = {
    address: "",
    output: "",
    api: DEFAULTS.api,
    stdin: false,
    solanaRpc: DEFAULTS.solanaRpc,
    offline: false,
    log: DEFAULTS.log,
  };
  readFlags(args, argv, DOWNLOAD_FLAGS);
  if ([args.address, args.output, args.api].includes("")) {
    printUsage();
    process.exit(EXIT.MISSING_REQUIRED_ARG);
  }
  refuseEndpoints(args);
  return args;
}

/**
 * Exits 12 unless the key derives `address`: catches a pasted wrong key before any request.
 */
function checkAddress(userPrivKey: Buffer, address: string): void {
  const wallet = new Wallet("0x" + userPrivKey.toString("hex"));
  if (wallet.address.toLowerCase() !== address.toLowerCase()) {
    process.stderr.write(`error: private key derives to ${wallet.address}, not ${address}\n`);
    process.exit(EXIT.ADDRESS_MISMATCH);
  }
}

async function readUserPrivKey(stdin: boolean): Promise<Buffer> {
  let rawKey = process.env["USER_PRIVATE_KEY"];
  if (stdin) rawKey = await readStdin();
  if (!rawKey) {
    process.stderr.write("error: USER_PRIVATE_KEY env var is required (or use --stdin)\n");
    process.exit(EXIT.MISSING_PRIVATE_KEY);
  }
  const hex = rawKey.replace(/^0x/, "");
  if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
    process.stderr.write("error: private key must be 32 bytes of hex (64 hex chars)\n");
    process.exit(EXIT.INVALID_PRIVATE_KEY);
  }
  return Buffer.from(hex, "hex");
}

async function main(): Promise<void> {
  const given = process.argv.slice(2);
  const start = given.findIndex((a) => a !== "--");
  const argv = start === -1 ? [] : given.slice(start);
  if (argv[0] === "bundle") {
    const args = parseBundleArgs(argv.slice(1));
    const userPrivKey = await readUserPrivKey(args.stdin);
    const { exitCode } = await runBundle(args, userPrivKey, runDeps());
    process.exit(exitCode);
  }
  if (argv[0] === "download") {
    const args = parseDownloadArgs(argv.slice(1));
    const userPrivKey = await readUserPrivKey(args.stdin);
    checkAddress(userPrivKey, args.address);
    const { exitCode } = await runDownload(args, userPrivKey, runDeps());
    process.exit(exitCode);
  }
  const args = parseArgs(argv[0] === "recover" ? argv.slice(1) : argv);
  const userPrivKey = await readUserPrivKey(args.stdin);
  checkAddress(userPrivKey, args.address);
  process.exit(await recover(args, userPrivKey));
}

main().catch((err) => {
  process.stderr.write(`error: ${(err as Error).message}\n`);
  process.exit(EXIT.UNEXPECTED);
});
