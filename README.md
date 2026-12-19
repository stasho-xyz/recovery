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

Options: `--channel`, `--aleph-api`, `--from-export`, `--solana-rpc`, `--offline`, `--verbose`,
`--stdin`, `--help`.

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

`--from-export` reads the file the same way it reads a nightly export, telling the two apart by
the first line:

```bash
( printf 'Wallet key: '; read -rs USER_PRIVATE_KEY; echo; export USER_PRIVATE_KEY
  npm run recover -- --from-export ./my-export.ndjson --address 0xYOUR_WALLET_ADDRESS \
    --output ./my-recovery.json )
```

It checks the file whole, the log's keys, the checkpoint, every entry's proof, your chain of
entries and every record, and asks a Solana RPC for the checkpoint's anchor (`--solana-rpc`,
default `https://api.mainnet-beta.solana.com`; that check rests on the RPC's answer). With
`--offline` it sends no request and reports the anchor as not checked. It cannot show that the
file holds your newest records, or all your records from before the log started; every run says
so. What each check and code means is in the
[guide](https://docs.stasho.xyz/guides/recover-your-data#recover-from-your-export).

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
| `2` | A required argument is missing, `recover` or `download` was given an argument it does not know (a `--flag=value` form included), or `--solana-rpc` is refused |
| `3` | The file is written, but some records were lost |
| `10` | No private key |
| `11` | The key is not 32 bytes of hex |
| `12` | The key derives to a different address than `--address` |
| `20` | The network API is unreachable |
| `21` | The export given to `--from-export` cannot be read (missing, a directory with no `*.ndjson`, a read error), or holds no verified message on `--channel`; an owner's export with no readable header, over 256 MiB, or made for another wallet |
| `22` | `download`: refused or not finished. Nothing is at `--output`; a whole file that could not be put there stays at `<output>.part`, and the message says so |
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
