import { createHash, createPublicKey, verify } from "node:crypto";

/**
 * A port of `@stasho/records-log`'s RFC 6962 inclusion proof (`merkle.ts`) and its signed
 * checkpoint reader (`checkpoint.ts`), on `node:crypto`: this tool is published alone and imports
 * no workspace package. `apps/backend/tests/recovery-log-proof.test.ts` holds the two equal.
 */

/** The records log's checkpoint origin, and the key name of its Ed25519 log signature. */
const ORIGIN = "stasho.xyz/records-log";

/**
 * A registry key and its dates, in unix seconds: valid from `from`, and until `to` when the key
 * is retired, its end `planned` or `compromised` (`to` and `reason` null while it is open).
 */
export type RegistryKey = {
  address: string;
  from: number;
  to: number | null;
  reason: "planned" | "compromised" | null;
};

/**
 * The registry keys Stasho has used, retired ones too, in lower case: a log's genesis names the
 * key current when it began, forever. A copy of the keys of `scripts/image/registry-keys.json`,
 * held equal to it by the backend's `recovery-log-proof.test.ts`.
 */
export const REGISTRY_KEYS: readonly RegistryKey[] = [
  {
    address: "0x96831daada3e72ea38bdae1a977081f10623b9ef",
    from: 1783600353,
    to: 1785418967,
    reason: "planned",
  },
  {
    address: "0x93e7131faf700ca16efb261a9668d99a9c5e8125",
    from: 1785860507,
    to: null,
    reason: null,
  },
];

/** The addresses of `REGISTRY_KEYS`. */
export const REGISTRY_ADDRESSES: readonly string[] = REGISTRY_KEYS.map((key) => key.address);

const HEX_64 = /^[0-9a-f]{64}$/;
/** A safe-integer size has at most 53 levels; anything longer is refused before hashing. */
const MAX_PATH = 64;

function sha256(...parts: Uint8Array[]): Buffer {
  const hash = createHash("sha256");
  for (const part of parts) hash.update(part);
  return hash.digest();
}

/** The RFC 6962 node hash SHA-256(0x01 ‖ left ‖ right), of two lowercase hex hashes. */
export function nodeHash(left: string, right: string): string {
  const prefix = Uint8Array.of(0x01);
  return sha256(prefix, Buffer.from(left, "hex"), Buffer.from(right, "hex")).toString("hex");
}

/** The largest power of two smaller than n, for n > 1. */
function splitPoint(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * The RFC 6962 leaf hash of one log entry: SHA-256(0x00 ‖ its raw bytes), as lowercase hex.
 *
 * Args:
 *   bytes: The entry's raw bytes, not hex.
 */
export function leafHash(bytes: Uint8Array): string {
  return sha256(Uint8Array.of(0x00), bytes).toString("hex");
}

/**
 * Folds `path[0..end)` from the top split down: `path[end - 1]` is the sibling at this level.
 * Null when the path is shorter or longer than the tree's shape for this index.
 */
function rootFromPath(
  leaf: string,
  at: { index: number; size: number },
  path: readonly string[],
  end: number,
): string | null {
  if (at.size === 1) return end === 0 ? leaf : null;
  const sibling = path[end - 1];
  if (sibling === undefined) return null;
  const k = splitPoint(at.size);
  if (at.index < k) {
    const left = rootFromPath(leaf, { index: at.index, size: k }, path, end - 1);
    return left === null ? null : nodeHash(left, sibling);
  }
  const right = rootFromPath(leaf, { index: at.index - k, size: at.size - k }, path, end - 1);
  return right === null ? null : nodeHash(sibling, right);
}

function isHash(value: unknown): value is string {
  return typeof value === "string" && HEX_64.test(value);
}

function isHashList(value: unknown, max: number): value is string[] {
  return Array.isArray(value) && value.length <= max && Array.from(value).every(isHash);
}

/** Whether `index` is a leaf of a `size`-leaf tree, both safe integers (false for non-numbers). */
function isPosition(index: number, size: number): boolean {
  if (!Number.isSafeInteger(index) || !Number.isSafeInteger(size)) return false;
  return index >= 0 && index < size;
}

/**
 * Whether `leaf` sits at `index` of the `size`-leaf RFC 6962 tree with this root, by its audit
 * path (nearest sibling first). False, never a throw, for anything malformed: a position outside
 * the tree, a path longer than 64, any hash that is not 64 lowercase hex characters, or a path of
 * the wrong length for the tree's shape.
 */
export function verifyInclusion(a: {
  leaf: string;
  index: number;
  size: number;
  path: readonly string[];
  root: string;
}): boolean {
  if (typeof a !== "object" || a === null || !isPosition(a.index, a.size)) return false;
  if (!isHashList(a.path, MAX_PATH) || !isHash(a.leaf) || !isHash(a.root)) return false;
  const computed = rootFromPath(a.leaf, { index: a.index, size: a.size }, a.path, a.path.length);
  return computed === a.root;
}

const MAX_NOTE_BYTES = 64 * 1024;
const MAX_SIGNATURES = 16;
const MAX_ORIGIN_BYTES = 255;
const SIGNATURE_PREFIX = "— ";
const ED25519_SIGNATURE_TYPE = 0x01;
/** The DER prefix that wraps a raw 32-byte Ed25519 public key as an SPKI key. */
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/**
 * The y-coordinates, sign bit cleared, of the Ed25519 points of small order below p (libsodium's
 * blocklist). OpenSSL accepts `R = small-order point, S = 0` under such a key for any message;
 * the package's verifier (noble, strict RFC 8032) refuses these keys.
 */
const SMALL_ORDER_Y = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
]);
/** p = 2^255 - 19, as big-endian hex, for comparing a y-coordinate's hex. */
const FIELD_PRIME_HEX = `7f${"ff".repeat(30)}ed`;
const DECIMAL = /^(0|[1-9][0-9]*)$/;
const SPACE_OR_PLUS = /[\p{White_Space}+]/u;
const LONE_SURROGATE = /\p{Cs}/u;

type NoteSignature = { name: string; keyId: string; signature: Uint8Array };

function fail(reason: string): never {
  throw new Error(`records-log checkpoint: ${reason}`);
}

function utf8Length(text: string): number {
  return Buffer.byteLength(text, "utf8");
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Standard padded base64; anything but the canonical encoding is refused. */
function decodeBase64(text: string, what: string): Uint8Array {
  let binary: string;
  try {
    binary = atob(text);
  } catch {
    fail(`${what} is not base64`);
  }
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  if (encodeBase64(bytes) !== text) fail(`${what} is not canonical padded base64`);
  return bytes;
}

/** Valid UTF-8 and no control character but newline (signed-note, Format). */
function checkCharacters(text: string): void {
  if (LONE_SURROGATE.test(text)) fail("note is not valid UTF-8: lone surrogate");
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x20 && code !== 0x0a) fail(`note has control character ${code} at ${i}`);
  }
}

/** A key name or origin: non-empty, no Unicode space, no plus. */
function checkName(what: string, name: string): void {
  if (name === "") fail(`${what} is empty`);
  if (SPACE_OR_PLUS.test(name)) fail(`${what} contains a space or a plus`);
}

/** tlog-cosignature, Cosigners: also at most 255 bytes and no control character. */
function checkOrigin(origin: string): void {
  checkName("origin", origin);
  checkCharacters(origin);
  if (origin.includes("\n")) fail("origin contains a newline");
  if (utf8Length(origin) > MAX_ORIGIN_BYTES) fail("origin is over 255 bytes");
}

function parseSize(line: string): number {
  if (!DECIMAL.test(line)) fail("size is not a decimal with no leading zero");
  const size = Number(line);
  if (!Number.isSafeInteger(size)) fail("size is above Number.MAX_SAFE_INTEGER");
  return size;
}

/** tlog-checkpoint, Note text: origin, size, root, then optional non-empty extension lines. */
function parseBody(body: string): { origin: string; size: number; root: string } {
  const lines = body.slice(0, -1).split("\n");
  if (lines.length < 3) fail(`checkpoint has ${lines.length} lines, fewer than 3`);
  if (lines.includes("")) fail("checkpoint has an empty line");
  const [origin = "", size = "", root = ""] = lines;
  checkOrigin(origin);
  const rootBytes = decodeBase64(root, "root");
  if (rootBytes.length !== 32) fail(`root is ${rootBytes.length} bytes, not 32`);
  return { origin, size: parseSize(size), root: Buffer.from(rootBytes).toString("hex") };
}

/** signed-note, Format: em dash, space, key name, space, base64(key ID || signature). */
function parseSignatureLine(line: string): NoteSignature {
  if (!line.startsWith(SIGNATURE_PREFIX)) fail("signature line does not start with an em dash");
  const fields = line.slice(SIGNATURE_PREFIX.length).split(" ");
  if (fields.length !== 2) fail("signature line is not a key name and a signature");
  const [name = "", encoded = ""] = fields;
  checkName("key name", name);
  const bytes = decodeBase64(encoded, "signature");
  if (bytes.length < 5) fail("signature is shorter than a key ID and one byte");
  return { name, keyId: Buffer.from(bytes.slice(0, 4)).toString("hex"), signature: bytes.slice(4) };
}

function parseSignatureLines(block: string): NoteSignature[] {
  if (block === "") fail("note has no signature line");
  if (!block.endsWith("\n")) fail("signature lines do not end with a newline");
  const lines = block.slice(0, -1).split("\n");
  if (lines.length > MAX_SIGNATURES) fail(`note has over ${MAX_SIGNATURES} signature lines`);
  const signatures = lines.map(parseSignatureLine);
  const keys = new Set(signatures.map((s) => `${s.name} ${s.keyId}`));
  if (keys.size !== signatures.length) fail("two signature lines share a key name and key ID");
  return signatures;
}

/** signed-note Ed25519 key ID: SHA-256(key name || 0x0A || 0x01 || public key)[:4], as hex. */
function noteKeyId(name: string, publicKey: Uint8Array): string {
  const type = Uint8Array.of(0x0a, ED25519_SIGNATURE_TYPE);
  return sha256(Buffer.from(name, "utf8"), type, publicKey).subarray(0, 4).toString("hex");
}

/** A public key the package refuses: of small order, or with a y-coordinate not below p. */
function isWeakKey(publicKey: Uint8Array): boolean {
  const y = Buffer.from(publicKey);
  y.writeUInt8(y.readUInt8(31) & 0x7f, 31);
  if (SMALL_ORDER_Y.has(y.toString("hex"))) return true;
  return Buffer.from(y).reverse().toString("hex") >= FIELD_PRIME_HEX;
}

function verifyEd25519(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  if (isWeakKey(publicKey)) return false;
  const key = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, publicKey]),
    format: "der",
    type: "spki",
  });
  return verify(null, message, key, signature);
}

/**
 * True only when exactly one signature line carries the origin as its key name and the key ID
 * of `publicKey`, and its signature verifies over the note body. False, never a throw.
 */
function signedByKey(
  body: Uint8Array,
  signatures: readonly NoteSignature[],
  publicKey: Uint8Array,
): boolean {
  try {
    const keyId = noteKeyId(ORIGIN, publicKey);
    const matching = signatures.filter((line) => line.name === ORIGIN && line.keyId === keyId);
    const [only] = matching;
    if (matching.length !== 1 || only === undefined) return false;
    return verifyEd25519(publicKey, body, only.signature);
  } catch {
    return false;
  }
}

/**
 * Reads a records-log checkpoint: a C2SP tlog-checkpoint over a signed note, refused on every
 * rule `@stasho/records-log`'s `parseSignedCheckpoint` refuses. Decode fetched bytes with
 * `new TextDecoder("utf-8", { fatal: true })` first: a lenient decode hides invalid UTF-8.
 *
 * Args:
 *   note: The signed note text, signature lines included.
 *
 * Returns:
 *   The tree size, its root as lowercase hex, and `signedBy`, which tells whether a 32-byte
 *   Ed25519 public key signed the note under the records log's origin.
 *
 * Throws:
 *   Error on a malformed note, one over 64 KiB or with over 16 signature lines, or a note for an
 *   origin other than the records log's.
 */
export function readCheckpoint(note: string): {
  size: number;
  root: string;
  /** Whether the 32-byte Ed25519 `publicKey` signed this note. */
  signedBy(publicKey: Uint8Array): boolean;
} {
  if (typeof note !== "string") fail("note is not a string");
  if (note.length > MAX_NOTE_BYTES) fail(`note is over ${MAX_NOTE_BYTES} bytes`);
  checkCharacters(note);
  if (utf8Length(note) > MAX_NOTE_BYTES) fail(`note is over ${MAX_NOTE_BYTES} bytes`);
  const split = note.lastIndexOf("\n\n");
  if (split === -1) fail("note has no blank line before its signature lines");
  const bodyText = note.slice(0, split + 1);
  const signatures = parseSignatureLines(note.slice(split + 2));
  const { origin, size, root } = parseBody(bodyText);
  if (origin !== ORIGIN) fail(`note is for another origin: ${JSON.stringify(origin)}`);
  const body = Buffer.from(bodyText, "utf8");
  return { size, root, signedBy: (publicKey) => signedByKey(body, signatures, publicKey) };
}
