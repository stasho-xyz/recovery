import { describe, expect, it } from "vitest";
import { leafHash } from "../src/log-proof.js";
import { BUNDLE_WIDTH, decodeBundle, entriesPath, rootFolder } from "../src/log-tiles.js";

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
  3: "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  7: "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  8: "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
};

/** SHA-256 of no bytes: the root of a tree with no leaves. */
const EMPTY_ROOT = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

function encode(entries: readonly Uint8Array[]): Uint8Array {
  const parts = entries.map((entry) => {
    const prefix = Buffer.from([entry.length >> 8, entry.length & 0xff]);
    return Buffer.concat([prefix, entry]);
  });
  return new Uint8Array(Buffer.concat(parts));
}

function hexOf(entries: readonly Uint8Array[]): string[] {
  return entries.map((entry) => Buffer.from(entry).toString("hex"));
}

describe("entriesPath", () => {
  it.each([
    [0, "tile/entries/000"],
    [255, "tile/entries/255"],
    [1000, "tile/entries/x001/000"],
    [1_234_567, "tile/entries/x001/x234/567"],
  ])("names bundle %i as %s", (index, path) => {
    expect(entriesPath(index)).toBe(path);
    expect(entriesPath(index, BUNDLE_WIDTH)).toBe(path);
  });

  it.each([
    [0, 1, "tile/entries/000.p/1"],
    [255, 17, "tile/entries/255.p/17"],
    [1000, 255, "tile/entries/x001/000.p/255"],
    [1_234_567, 128, "tile/entries/x001/x234/567.p/128"],
  ])("names bundle %i of width %i as %s", (index, width, path) => {
    expect(entriesPath(index, width)).toBe(path);
  });

  it.each([
    [-1, undefined],
    [0.5, undefined],
    [Number.NaN, undefined],
    [2 ** 53, undefined],
    [0, 0],
    [0, 257],
    [0, 1.5],
  ])("refuses index %s with width %s", (index, width) => {
    expect(() => entriesPath(index, width)).toThrow(RangeError);
  });
});

describe("decodeBundle", () => {
  it("decodes the entries a bundle was made from", () => {
    const entries = [Buffer.alloc(0), Buffer.from("one"), Buffer.alloc(0xffff, 7)];
    expect(hexOf(decodeBundle(encode(entries)))).toEqual(hexOf(entries));
  });

  it("decodes a full bundle and an empty one", () => {
    const entries = Array.from({ length: BUNDLE_WIDTH }, (_, i) => Buffer.from(`entry ${i}`));
    expect(hexOf(decodeBundle(encode(entries)))).toEqual(hexOf(entries));
    expect(decodeBundle(new Uint8Array())).toEqual([]);
  });

  it("returns copies that later changes to the bytes do not reach", () => {
    const bytes = Buffer.from(encode([Buffer.from("abc")]));
    const [entry] = decodeBundle(bytes);
    bytes[2] = 0x7a;
    expect(Buffer.from(entry ?? []).toString("utf8")).toBe("abc");
  });

  it("refuses a truncated length prefix", () => {
    const bytes = encode([Buffer.from("abc")]);
    expect(() => decodeBundle(Uint8Array.of(...bytes, 0x00))).toThrow(RangeError);
  });

  it("refuses a truncated entry", () => {
    const bytes = encode([Buffer.from("abc"), Buffer.from("defg")]);
    expect(() => decodeBundle(bytes.subarray(0, bytes.length - 1))).toThrow(RangeError);
  });

  it("refuses 257 entries", () => {
    const entries = Array.from({ length: BUNDLE_WIDTH + 1 }, () => Buffer.from("x"));
    expect(() => decodeBundle(encode(entries))).toThrow(RangeError);
  });
});

const BAD_LEAVES = [
  "",
  "ab",
  "A".repeat(64),
  `0x${"a".repeat(62)}`,
  `${"a".repeat(64)}\n`,
  "g".repeat(64),
  `z${"a".repeat(64)}`,
  `${"a".repeat(64)}z`,
];

describe("rootFolder", () => {
  it("has the empty root before any leaf", () => {
    const folder = rootFolder();
    expect(folder.size()).toBe(0);
    expect(folder.root()).toBe(EMPTY_ROOT);
  });

  it.each([1, 2, 3, 7, 8])("folds the RFC 6962 root of %i leaves", (n) => {
    const folder = rootFolder();
    for (const leaf of LEAVES.slice(0, n)) folder.add(leaf);
    expect(folder.size()).toBe(n);
    expect(folder.root()).toBe(ROOTS[n]);
  });

  it("gives each prefix's root along the way without changing the final one", () => {
    const folder = rootFolder();
    LEAVES.forEach((leaf, i) => {
      folder.add(leaf);
      const expected = ROOTS[i + 1];
      if (expected !== undefined) expect(folder.root()).toBe(expected);
    });
    expect(folder.root()).toBe(ROOTS[8]);
  });

  it.each(BAD_LEAVES)("refuses the leaf %j", (leaf) => {
    const folder = rootFolder();
    expect(() => folder.add(leaf)).toThrow(RangeError);
    expect(folder.size()).toBe(0);
  });
});
