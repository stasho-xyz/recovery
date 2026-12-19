# Stasho recovery script

Rebuilds your Stasho projects and deployment history from the signed records your wallet published
to the public network, and can rebuild an App VM deployment's bundle. Your wallet key stays on your
machine: the script reads it from the environment or standard input and sends it nowhere. It checks
every message against its hash and its signature before it reads it. It talks to a public API node
(`--aleph-api`, `https://api.aleph.im` by default), so the Stasho backend is not involved. It also
reads your owner's export, the file Stasho gives you with every record it holds for your wallet
and their proofs: see [Your owner's export](#your-owners-export).

This directory is a repository folder, not an npm package: `package.json` sets `private: true`.
The full walkthrough is at <https://docs.stasho.xyz/guides/recover-your-data>; the record formats
are at <https://docs.stasho.xyz/reference/storage-schema>.

## Requirements

- Node.js 22 or later
- Your wallet's private key (32 bytes of hex) and its address

## Install

```bash
npm ci --ignore-scripts
```

## Run

Read the key so it stays out of your shell history and your later commands:

```bash
( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
  npm run recover -- --address 0xYOUR_WALLET_ADDRESS --output ./my-recovery.json )
```

Or pipe the key from a password manager with `--stdin`:

```bash
op read "op://Private/My wallet/private key" \
  | npm run recover -- --stdin --address 0xYOUR_WALLET_ADDRESS --output ./my-recovery.json
```

Options: `--channel`, `--aleph-api`, `--from-export`, `--solana-rpc`, `--log`, `--offline`,
`--verbose`, `--stdin`, `--help`.

`--from-export PATH` reads the messages from an export instead of the network: a file or directory
of the same signed messages, one per line, as Stasho's nightly export writes them. A directory is
read file by file in name order, every `*.ndjson` directly inside it. The run makes no network
request.

- Lines on `--channel`, and STORE and FORGET lines on any channel, are checked against their hash
  and signature before use. Other lines are only parsed, to read their channel.
- A line that fails a check is left out with an `EXPORT_LINE_REJECTED` warning and makes the run
  incomplete (exit `3`). A line the script cannot check (not inline, or not signed on ETH) is left
  out with an `EXPORT_LINE_SKIPPED` warning and does not.
- A FORGET counts against a STORE the export holds only when its signer is the STORE's sender, its
  owner or a sender the wallet authorized (`STORE_FORGET_IGNORED` otherwise). When the export does
  not hold the STORE, the signer cannot be checked: `STORE_FORGET_UNVERIFIED`.
- Every run warns `EXPORT_COMPLETENESS_UNPROVEN`: signatures prove each record is genuine, not that
  the export holds every record.
- An export cannot show that the network's garbage collection removed a STORE, so a deployment
  whose bytes were collected still reads `resolved`.
- `alephApiUrl` in the file is still `--aleph-api`, where the `bundle` command fetches the bytes.

## Your owner's export

`download` fetches your owner's export from Stasho's API:

```bash
( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
  npm run recover -- download --address 0xYOUR_WALLET_ADDRESS --output ./my-export.ndjson )
```

It sends `GET <api>/api/owner-export` with an `x-stasho-wallet-auth` header that your key signs
here; the key is never sent. `--api` names the API (default `https://api.stasho.xyz`; https, or
http on localhost only). Neither `--output` nor `<output>.part` may exist yet: the file streams
into `<output>.part` and moves to `--output` once its `end` line shows it is whole. A download
you stop leaves `<output>.part`; delete it before you run again.

The file written is then checked: the file's own checks, the anchor on Solana and the check
against the public log, as `--from-export` makes them below (`--solana-rpc`, `--log`, `--offline`
as there). When any of them fails, the file stays at `--output`, `download` exits `23`, one line
names each failure code, and a line for each code gives its first failure in full; when the file
is older than your newest records, move it aside and run `download` again in a few minutes. A
check that could not be made, such as the log's when it does not answer, leaves exit `0`, with a
line that says so. `download` does not run what only `recover` finds: decryption, the check of
who signed each record, and the rebuild of your projects; run `recover --from-export` on the file
for those.

`--from-export` reads the file the same way it reads a nightly export, telling the two apart by
the first line:

```bash
( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
  npm run recover -- --from-export ./my-export.ndjson --address 0xYOUR_WALLET_ADDRESS \
    --output ./my-recovery.json )
```

It checks the file whole, the log's keys, the checkpoint, every entry's proof, your chain of
entries and every record, and asks a Solana RPC for the checkpoint's anchor (`--solana-rpc`,
default `https://api.mainnet-beta.solana.com`; that check rests on the RPC's answer). The tool
carries Stasho's registry keys in its source, each with its dates: a log cannot be started under
a key retired as planned, and inside a log the log's own key records decide.

### The check against the public log

Then it checks the file against the public log (`--log`, default
`https://api.stasho.xyz/records-log`; https, or http on localhost only, with no query). It reads
the log's entries up to the log's own checkpoint: they must hash to the file's checkpoint and to
the log's, every entry of yours, every key record and genesis below the file's checkpoint must be
in the file, every deployment of yours from before the log started must be in the file or named
by an erase entry of yours, and the log must hold no entry of yours after the file's checkpoint.
The requests are `GET`s of the log's public files; the tool adds no key, address or header, and
follows no redirect. The newest anchor the log keys paid for on Solana is read first, since the
log anchors a checkpoint before it publishes it, and the log served is held to it. With
`--offline` no request is sent and both checks are reported as not made.

It reads at most 8 requests a second, in bundles of 256 entries, with 30 seconds a request and
10 minutes for the whole check (a log beyond about 1.2 million entries reads as not checked).
`recover --verbose` prints the requests sent and the bytes fetched.

When the check passes and nothing else failed, the run's first warning names the log's origin and
how many entries it held, says the file holds every entry of yours among them, and says what the
newest anchor read on Solana was compared with, on which RPC's answer. When the newest anchor
could not be read, it says so: the tool could not check that the log served its newest checkpoint,
and the check rests on that log alone (run it again later, or name another `--solana-rpc`). When
the check is not made (`--offline`, a checkpoint the file's own checks did not trust, a log that
does not answer or answers 429, the 10-minute limit, or an anchor less than 15 minutes old above
the log served: "Try again in a few minutes") the run warns `LOG_UNCHECKED`, which is not a
failure, and the first warning keeps the form that says what the file alone cannot show. Whatever
the check shows, it cannot show that your projects, permissions and changes to deployments from
before the log started are all there, nor entries no checkpoint covers yet. After a rotation of
the log's key above the file's checkpoint, the anchor sees nothing the new key anchored, and the
check rests on the log served alone.

The check's failures, each `complete: false` and exit `3` (exit `23` from `download`):

- `LOG_MISMATCH`: the log served does not match the file's checkpoint: "Check the address given
  to --log, or run with --offline to leave the log and the anchor unchecked." Or it does not agree
  with its own anchor on Solana; or it is behind its own anchor (a computer clock that runs fast
  gives that result too: check this computer's clock). These two rest on the Solana RPC's answer
  too: "Run the check again later, or name another Solana RPC with --solana-rpc if this one may be
  wrong; --offline leaves the log and the anchor unchecked."
- `EXPORT_ENTRY_MISSING`: the file lacks an entry the log holds below its checkpoint, or holds it
  with other bytes.
- `EXPORT_RECORD_MISSING`: the file lacks a deployment of yours from before the log started.
- `EXPORT_BEHIND_LOG`: the log holds entries of yours newer than the file's checkpoint: move the
  file aside and download again in a few minutes.

What each check and code means, and what to do, is in the
[guide](https://docs.stasho.xyz/guides/recover-your-data#the-check-against-the-public-log).

## The `bundle` command

Rebuilds one App VM deployment's bundle from a recovery file you already made:

```bash
( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
  npm run recover -- bundle --from ./my-recovery.json --deployment deploy_XXXXXXXXXXXX \
    --output ./bundle.tar.gz )
```

It checks that the key derives the recovery file's encryption key, that the downloaded bytes match
the deployment's `bundleHash`, and that the envelope decrypts, then writes the decrypted archive.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Complete: every record was recovered |
| `2` | A required argument is missing, a flag has no value after it, `recover` or `download` was given an argument it does not know (a `--flag=value` form included), or `--solana-rpc` or `--log` is refused |
| `3` | The file is written, but some records were lost or a check failed (a record's, the anchor's on Solana, or the public log's, which may be another log than the file's); the warnings say which |
| `10` | No private key |
| `11` | The key is not 32 bytes of hex |
| `12` | The key derives to a different address than `--address` |
| `20` | The network API is unreachable |
| `21` | The export given to `--from-export` cannot be read (missing, a directory with no `*.ndjson`, a read error), or holds no verified message on `--channel`; an owner's export with no readable header, over 256 MiB, or made for another wallet |
| `22` | `download`: refused or not finished. Nothing is at `--output`; a whole file that could not be put there stays at `<output>.part`, and the message says so |
| `23` | `download`: the file is written and kept at `--output`, but a check of it failed (its own checks, the anchor on Solana, or the check against the public log); the message names each |
| `30` | `bundle`: the bytes do not match the recorded `bundleHash` |
| `31` | `bundle`: the key does not derive the recovery file's encryption key |
| `32` | `bundle`: the deployment is not in the file, has no `bundleHash` or `cid`, or the file is not a recovery file |
| `33` | `bundle`: not a `stasho-bundle` envelope, or it cannot be decrypted |
| `99` | Unexpected error; the message says what |

## Output

The script writes one JSON file with your projects, deployments, `complete`, `stats` and
`warnings`. The field list is in the
[guide](https://docs.stasho.xyz/guides/recover-your-data#_3-inspect-the-output).

## Warning codes

The codes and what to do about each are in the
[guide](https://docs.stasho.xyz/guides/recover-your-data#warning-codes).

## Dependencies

Three runtime packages, pinned exactly in `package.json` and `package-lock.json`:

- `eciesjs`: ECIES-secp256k1 decryption of the key wraps
- `ethers`: wallet and signature verification
- `tsx`: runs the TypeScript entry point (`src/main.ts`) without a build step

`npm audit --omit=dev` reports the `ws` advisory through `ethers` and an `esbuild` advisory
through `tsx`. The script opens no WebSocket, and it does not run esbuild's development server.

## Tests

```bash
npm ci --ignore-scripts
npm run typecheck
npm test
```

These run from a copy of this directory alone: the test fixtures are vendored under
`test/fixtures/messages/`.

## License

MIT, see [LICENSE](LICENSE).
