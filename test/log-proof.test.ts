import { createHash, generateKeyPairSync, sign, type KeyObject } from "node:crypto";
import { describe, expect, it } from "vitest";
import { leafHash, readCheckpoint, verifyInclusion } from "../src/log-proof.js";

const ORIGIN = "stasho.xyz/records-log";

/** The leaf inputs of the RFC 6962 test vectors (certificate-transparency's merkle tests). */
const INPUTS = [
  "",
  "00",
  "10",
  "2021",
  "3031",
  "40414243",
  "5051525354555657",
  "606162636465666768696a6b6c6d6e6f",
];
const LEAVES = INPUTS.map((hex) => leafHash(Buffer.from(hex, "hex")));

/** The published roots of the first n of those leaves. */
const ROOTS: Record<number, string> = {
  1: "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  2: "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
};

function sha256(...parts: Buffer[]): string {
  return createHash("sha256").update(Buffer.concat(parts)).digest("hex");
}

function node(left: string, right: string): string {
  return sha256(Buffer.from([1]), Buffer.from(left, "hex"), Buffer.from(right, "hex"));
}

function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

function root(leaves: readonly string[]): string {
  if (leaves.length === 1) return leaves[0] ?? "";
  const k = split(leaves.length);
  return node(root(leaves.slice(0, k)), root(leaves.slice(k)));
}

function path(leaves: readonly string[], index: number): string[] {
  if (leaves.length === 1) return [];
  const k = split(leaves.length);
  if (index < k) return [...path(leaves.slice(0, k), index), root(leaves.slice(k))];
  return [...path(leaves.slice(k), index - k), root(leaves.slice(0, k))];
}

function flipByte(hash: string): string {
  return `${hash.slice(0, 10)}${hash[10] === "0" ? "1" : "0"}${hash.slice(11)}`;
}

describe("leafHash", () => {
  it("hashes the empty entry as SHA-256 of a single zero byte", () => {
    expect(LEAVES[0]).toBe("6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d");
  });
});

describe("verifyInclusion", () => {
  it.each([1, 2, 7, 8])("proves every leaf of the RFC 6962 tree of %i", (n) => {
    const leaves = LEAVES.slice(0, n);
    expect(root(leaves)).toBe(ROOTS[n]);
    for (let i = 0; i < n; i++) {
      const args = { leaf: leaves[i] ?? "", index: i, size: n, path: path(leaves, i) };
      expect(verifyInclusion({ ...args, root: ROOTS[n] ?? "" })).toBe(true);
    }
  });

  it("proves leaf 5 of 8 by the published path", () => {
    const published = [
      "bc1a0643b12e4d2d7c77918f44e0f4f79a838b6cf9ec5b5c283e1f4d88599e6b",
      "ca854ea128ed050b41b35ffc1b87b8eb2bde461e9e3b5596ece6b9d5975a0ae0",
      "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    ];
    const args = { leaf: LEAVES[5] ?? "", index: 5, size: 8, path: published };
    expect(verifyInclusion({ ...args, root: ROOTS[8] ?? "" })).toBe(true);
  });

  const leaves = LEAVES.slice(0, 7);
  const good = {
    leaf: leaves[2] ?? "",
    index: 2,
    size: 7,
    path: path(leaves, 2),
    root: root(leaves),
  };

  it("refuses a path with one changed byte", () => {
    for (let at = 0; at < good.path.length; at++) {
      const changed = good.path.map((hash, i) => (i === at ? flipByte(hash) : hash));
      expect(verifyInclusion({ ...good, path: changed })).toBe(false);
    }
  });

  it("refuses a short path and a long one", () => {
    expect(verifyInclusion({ ...good, path: good.path.slice(0, -1) })).toBe(false);
    expect(verifyInclusion({ ...good, path: [...good.path, good.root] })).toBe(false);
  });

  it("refuses an index at or past the size, even with a path that folds to the root", () => {
    const eight = LEAVES.slice(0, 8);
    const last = { leaf: eight[7] ?? "", size: 8, path: path(eight, 7), root: ROOTS[8] ?? "" };
    expect(verifyInclusion({ ...last, index: 7 })).toBe(true);
    expect(verifyInclusion({ ...last, index: 8 })).toBe(false);
    expect(verifyInclusion({ ...last, index: 15 })).toBe(false);
  });

  it("refuses a negative index", () => {
    expect(verifyInclusion({ ...good, index: -1 })).toBe(false);
  });

  it("refuses the wrong leaf, the wrong root and hashes that are not lowercase hex", () => {
    expect(verifyInclusion({ ...good, leaf: leaves[3] ?? "" })).toBe(false);
    expect(verifyInclusion({ ...good, root: flipByte(good.root) })).toBe(false);
    expect(verifyInclusion({ ...good, root: good.root.toUpperCase() })).toBe(false);
    expect(verifyInclusion({ ...good, path: good.path.map((h) => h.slice(2)) })).toBe(false);
  });
});

function rawPublicKey(key: KeyObject): Uint8Array {
  return new Uint8Array(key.export({ format: "der", type: "spki" }).subarray(12));
}

function keyId(name: string, publicKey: Uint8Array): Buffer {
  const input = Buffer.concat([Buffer.from(name, "utf8"), Buffer.from([0x0a, 0x01]), publicKey]);
  return createHash("sha256").update(input).digest().subarray(0, 4);
}

function signedNote(body: string, origin = ORIGIN): { note: string; publicKey: Uint8Array } {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const raw = rawPublicKey(publicKey);
  const signature = sign(null, Buffer.from(body, "utf8"), privateKey);
  const line = Buffer.concat([keyId(origin, raw), signature]).toString("base64");
  return { note: `${body}\n— ${origin} ${line}\n`, publicKey: raw };
}

/** Small-order points (both signs) and encodings with y not below p: libsodium's blocklist. */
const WEAK_KEYS = [
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "f0ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
].map((key) => new Uint8Array(Buffer.from(key, "hex")));

/** The nine (key, R) pairs the review found OpenSSL accepting with S = 0 and noble refusing. */
const WEAK_PAIRS: Array<[Uint8Array, Uint8Array]> = [
  ["01000000", "01000000"],
  ["00000080", "ecffff7f"],
  ["c717037a", "c71703fa"],
  ["c71703fa", "00000080"],
  ["eeffff7f", "01000000"],
  ["edffff7f", "00000000"],
  ["edffff7f", "00000080"],
  ["edffffff", "01000000"],
  ["edffffff", "ecffff7f"],
].map(([key, r]) => [weakKey(key ?? ""), weakKey(r ?? "")]);

/** The weak key whose first four and last four hex characters are `ends`. */
function weakKey(ends: string): Uint8Array {
  const [head, tail] = [ends.slice(0, 4), ends.slice(4)];
  const key = WEAK_KEYS.find((k) => hex(k).startsWith(head) && hex(k).endsWith(tail));
  if (key === undefined) throw new Error(`no weak key ${ends}`);
  return key;
}

function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

/** A note signed `R ‖ 0` under `key`'s key ID: valid under OpenSSL for some messages. */
function weakNote(body: string, key: Uint8Array, r: Uint8Array): string {
  const line = Buffer.concat([keyId(ORIGIN, key), r, Buffer.alloc(32)]).toString("base64");
  return `${body}\n— ${ORIGIN} ${line}\n`;
}

const ROOT_8 = ROOTS[8] ?? "";
const BODY = `${ORIGIN}\n8\n${Buffer.from(ROOT_8, "hex").toString("base64")}\n`;

describe("readCheckpoint", () => {
  it("reads the size and root and knows the key that signed it", () => {
    const { note, publicKey } = signedNote(BODY);
    const checkpoint = readCheckpoint(note);
    expect(checkpoint.size).toBe(8);
    expect(checkpoint.root).toBe(ROOT_8);
    expect(checkpoint.signedBy(publicKey)).toBe(true);
  });

  it("refuses another key, a key of the wrong length and a changed body", () => {
    const { note, publicKey } = signedNote(BODY);
    const other = signedNote(BODY).publicKey;
    expect(readCheckpoint(note).signedBy(other)).toBe(false);
    expect(readCheckpoint(note).signedBy(publicKey.subarray(1))).toBe(false);
    const changed = note.replace(`${ORIGIN}\n8\n`, `${ORIGIN}\n9\n`);
    expect(readCheckpoint(changed).signedBy(publicKey)).toBe(false);
  });

  it("refuses a small-order or non-canonical key, which OpenSSL lets sign any note", () => {
    for (const body of [BODY, BODY.replace("\n8\n", "\n9\n")]) {
      for (const [key, r] of WEAK_PAIRS) {
        expect(readCheckpoint(weakNote(body, key, r)).signedBy(key), hex(key)).toBe(false);
      }
    }
  });

  it("refuses every small-order R, S = 0 signature under every weak key encoding", () => {
    for (const key of WEAK_KEYS) {
      for (const r of WEAK_KEYS) {
        expect(readCheckpoint(weakNote(BODY, key, r)).signedBy(key), hex(key)).toBe(false);
      }
    }
  });

  it("throws on a note for another origin, even one signed under that origin", () => {
    const body = BODY.replace(ORIGIN, "example.com/log");
    expect(() => readCheckpoint(signedNote(body, "example.com/log").note)).toThrow(
      /another origin/,
    );
  });

  const shortRoot = `${ORIGIN}\n8\n${Buffer.alloc(31).toString("base64")}\n`;
  it.each([
    ["no signature line", `${BODY}\n`, "no signature line"],
    ["no blank line", BODY, "no blank line"],
    ["a size with a leading zero", signedNote(BODY.replace("\n8\n", "\n08\n")).note, "decimal"],
    ["a short root", signedNote(shortRoot).note, "root is 31 bytes"],
    ["a control character", signedNote(`${BODY}a\tb\n`).note, "control character"],
    ["a root in padless base64", signedNote(BODY.replace("=\n", "\n")).note, "base64"],
  ])("throws on a note with %s", (_label, note, reason) => {
    expect(() => readCheckpoint(note)).toThrow(reason);
  });
});
