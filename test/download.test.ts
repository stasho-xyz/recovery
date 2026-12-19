import {
  chmodSync,
  copyFileSync,
  existsSync,
  linkSync,
  lstatSync,
  mkdtempSync,
  readFileSync,
  readlinkSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Wallet, verifyMessage } from "ethers";
import { afterAll, describe, expect, it, vi } from "vitest";
import { DEFAULT_API, runDownload } from "../src/download.js";
import type { RunDeps } from "../src/run.js";

/** `linkSync` and `copyFileSync` as the real ones, so a test can make one fail once. */
vi.mock("node:fs", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:fs")>();
  return {
    ...actual,
    linkSync: vi.fn(actual.linkSync),
    copyFileSync: vi.fn(actual.copyFileSync),
  };
});

/** The error a filesystem call fails with, as node gives it. */
function fsError(code: string): NodeJS.ErrnoException {
  return Object.assign(new Error(`${code}: refused, link`), { code });
}

/**
 * The `download` command (spec 2026-12-16-owner-export § 6): the wallet key signs the read
 * header on the owner's machine and is never sent; the file is kept only when whole.
 */

const FIXTURE = new URL("./fixtures/owner-export/whole.ndjson", import.meta.url);
const whole = readFileSync(FIXTURE);
const KEY_HEX = "c4".repeat(32);
const KEY = Buffer.from(KEY_HEX, "hex");
const WALLET = new Wallet(`0x${KEY_HEX}`);
const NOW = new Date("2026-12-18T12:00:00.000Z");
const SCRATCH = mkdtempSync(join(tmpdir(), "owner-export-download-"));
afterAll(() => {
  rmSync(SCRATCH, { recursive: true, force: true });
});

type Sent = { url: string; init: RequestInit | undefined };

function api(answer: () => Response, sent: Sent[]): typeof fetch {
  return (input, init) => {
    sent.push({ url: String(input), init });
    return Promise.resolve(answer());
  };
}

let runs = 0;
async function download(
  answer: () => Response,
  over: { address?: string; api?: string; output?: string } = {},
) {
  runs += 1;
  const output = over.output ?? join(SCRATCH, `export-${runs}.ndjson`);
  const sent: Sent[] = [];
  const stderr: string[] = [];
  const deps: RunDeps = {
    fetchImpl: api(answer, sent),
    stderr: (line) => stderr.push(line),
    now: () => NOW,
  };
  const args = { address: over.address ?? WALLET.address, output, api: over.api ?? DEFAULT_API };
  const { exitCode } = await runDownload(args, KEY, deps);
  return { exitCode, output, sent, stderr };
}

function ok(body: BodyInit = whole): Response {
  return new Response(body, { status: 200, headers: { "content-type": "application/x-ndjson" } });
}

function nothingLeft(output: string): void {
  expect(existsSync(output)).toBe(false);
  expect(existsSync(`${output}.part`)).toBe(false);
}

function headerOf(sent: Sent[]): string {
  const headers = sent[0]?.init?.headers as Record<string, string> | undefined;
  return headers?.["x-stasho-wallet-auth"] ?? "";
}

describe("runDownload", () => {
  it("downloads with a header signed over stasho-records:1:read:<address>:<ms>", async () => {
    const { exitCode, output, sent } = await download(() => ok());
    expect(exitCode).toBe(0);
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).toBe("https://api.stasho.xyz/api/owner-export");
    expect(sent[0]?.init?.method).toBe("GET");
    const address = WALLET.address.toLowerCase();
    const [named, ms, signature] = headerOf(sent).split(".");
    expect(named).toBe(address);
    expect(Number(ms)).toBe(NOW.getTime());
    const text = `stasho-records:1:read:${address}:${ms}`;
    expect(verifyMessage(text, signature ?? "").toLowerCase()).toBe(address);
    expect(readFileSync(output)).toEqual(whole);
    expect(statSync(output).mode & 0o777).toBe(0o600);
    expect(existsSync(`${output}.part`)).toBe(false);
  });

  it("follows no redirect and times the request out", async () => {
    const { sent } = await download(() => ok());
    expect(sent[0]?.init?.redirect).toBe("error");
    expect(sent[0]?.init?.signal).toBeInstanceOf(AbortSignal);
  });

  it("never sends the key", async () => {
    const { sent } = await download(() => ok());
    expect(JSON.stringify(sent)).not.toContain(KEY_HEX);
  });

  it("removes the partial file and exits 22 when the stream ends without an end line", async () => {
    const lines = whole.toString("utf8").trimEnd().split("\n");
    const cut = `${lines.slice(0, -1).join("\n")}\n`;
    const { exitCode, output, stderr } = await download(() => ok(cut));
    expect(exitCode).toBe(22);
    nothingLeft(output);
    expect(stderr).toHaveLength(1);
    expect(stderr[0]).toMatch(/not whole/);
  });

  it("removes the partial file and exits 22 when the stream breaks", async () => {
    let pulls = 0;
    const broken = new ReadableStream<Uint8Array>({
      pull(controller) {
        pulls += 1;
        if (pulls === 1) controller.enqueue(whole.subarray(0, 500));
        else controller.error(new Error("connection reset"));
      },
    });
    const { exitCode, output, stderr } = await download(() => ok(broken));
    expect(exitCode).toBe(22);
    nothingLeft(output);
    expect(stderr[0]).toMatch(/broke off after 500 bytes/);
  });

  it("exits 22 on a file that is not an owner's export", async () => {
    const { exitCode, output } = await download(() => ok("<html>hello</html>\n"));
    expect(exitCode).toBe(22);
    nothingLeft(output);
  });

  it("refuses an --api that is not https, localhost apart", async () => {
    const refused = await download(() => ok(), { api: "http://api.stasho.xyz" });
    expect(refused.exitCode).toBe(22);
    expect(refused.sent).toHaveLength(0);
    nothingLeft(refused.output);
    const local = await download(() => ok(), { api: "http://localhost:3001/" });
    expect(local.exitCode).toBe(0);
    expect(local.sent[0]?.url).toBe("http://localhost:3001/api/owner-export");
  });

  it("refuses an --api with a user name, password, query or fragment", async () => {
    const apis = [
      "https://u:p@api.stasho.xyz",
      "https://u@api.stasho.xyz",
      "https://api.stasho.xyz/?x=1",
      "https://api.stasho.xyz/#f",
      "https://api.stasho.xyz?",
    ];
    for (const api of apis) {
      const { exitCode, sent, output } = await download(() => ok(), { api });
      expect(exitCode, api).toBe(22);
      expect(sent).toHaveLength(0);
      nothingLeft(output);
    }
  });

  it("keeps a base path of --api", async () => {
    for (const api of ["https://h.example/base", "https://h.example/base/"]) {
      const { sent } = await download(() => ok(), { api });
      expect(sent[0]?.url).toBe("https://h.example/base/api/owner-export");
    }
  });

  it("refuses a whole file made for another wallet", async () => {
    const otherKey = Buffer.from("c6".repeat(32), "hex");
    const other = new Wallet(`0x${"c6".repeat(32)}`).address;
    const output = join(SCRATCH, "other-owner.ndjson");
    const stderr: string[] = [];
    const deps: RunDeps = {
      fetchImpl: api(() => ok(), []),
      stderr: (line) => stderr.push(line),
      now: () => NOW,
    };
    const args = { address: other, output, api: DEFAULT_API };
    const { exitCode } = await runDownload(args, otherKey, deps);
    expect(exitCode).toBe(22);
    nothingLeft(output);
    expect(stderr[0]).toMatch(/made for 0xac1a.*not/);
  });

  it("refuses a .part already there, a regular file or a link, before any request", async () => {
    const output = join(SCRATCH, "stale.ndjson");
    writeFileSync(`${output}.part`, "the owner's own");
    const stale = await download(() => ok(), { output });
    expect(stale.exitCode).toBe(22);
    expect(stale.sent).toHaveLength(0);
    expect(stale.stderr[0]).toMatch(/stale\.ndjson\.part already exists/);
    expect(readFileSync(`${output}.part`, "utf8")).toBe("the owner's own");
    expect(existsSync(output)).toBe(false);

    const linked = join(SCRATCH, "linked.ndjson");
    const victim = join(SCRATCH, "victim.txt");
    writeFileSync(victim, "victim");
    symlinkSync(victim, `${linked}.part`);
    const viaLink = await download(() => ok(), { output: linked });
    expect(viaLink.exitCode).toBe(22);
    expect(viaLink.sent).toHaveLength(0);
    expect(readFileSync(victim, "utf8")).toBe("victim");
    expect(readlinkSync(`${linked}.part`)).toBe(victim);
    expect(existsSync(linked)).toBe(false);

    const dangling = join(SCRATCH, "dangling.ndjson");
    symlinkSync(join(SCRATCH, "nowhere"), `${dangling}.part`);
    const viaDangling = await download(() => ok(), { output: dangling });
    expect(viaDangling.exitCode).toBe(22);
    expect(existsSync(join(SCRATCH, "nowhere"))).toBe(false);
  });

  it("makes no request when the .part cannot be created", async () => {
    const output = join(SCRATCH, "no-such-dir", "export.ndjson");
    const { exitCode, sent, stderr } = await download(() => ok(), { output });
    expect(exitCode).toBe(22);
    expect(sent).toHaveLength(0);
    expect(stderr[0]).toMatch(/cannot create .*No request was made/);
  });

  it("keeps the checked file at .part when something appeared at --output meanwhile", async () => {
    const output = join(SCRATCH, "appeared.ndjson");
    const { exitCode, stderr } = await download(() => {
      writeFileSync(output, "someone else's");
      return ok();
    }, { output });
    expect(exitCode).toBe(22);
    expect(readFileSync(output, "utf8")).toBe("someone else's");
    expect(readFileSync(`${output}.part`)).toEqual(whole);
    expect(stderr).toHaveLength(1);
    expect(stderr[0]).toMatch(/appeared .*whole, checked export is at .*appeared\.ndjson\.part/);
  });

  it.each(["EPERM", "ENOTSUP", "EOPNOTSUPP", "EXDEV"])(
    "copies the checked file into place when a hard link fails with %s",
    async (code) => {
      vi.mocked(linkSync).mockImplementationOnce(() => {
        throw fsError(code);
      });
      const { exitCode, output } = await download(() => ok());
      expect(exitCode).toBe(0);
      expect(readFileSync(output)).toEqual(whole);
      expect(existsSync(`${output}.part`)).toBe(false);
      expect(statSync(output).mode & 0o777).toBe(0o600);
    },
  );

  it("sets mode 600 on a copy the filesystem made wider", async () => {
    const actual = await vi.importActual<typeof import("node:fs")>("node:fs");
    vi.mocked(linkSync).mockImplementationOnce(() => {
      throw fsError("EPERM");
    });
    vi.mocked(copyFileSync).mockImplementationOnce((from, to, mode) => {
      actual.copyFileSync(from, to, mode);
      chmodSync(to, 0o644);
    });
    const { exitCode, output } = await download(() => ok());
    expect(exitCode).toBe(0);
    expect(statSync(output).mode & 0o777).toBe(0o600);
  });

  it("never replaces a file that appeared when the copy takes the link's place", async () => {
    const output = join(SCRATCH, "appeared-copy.ndjson");
    vi.mocked(linkSync).mockImplementationOnce(() => {
      writeFileSync(output, "someone else's");
      throw fsError("EPERM");
    });
    const { exitCode, stderr } = await download(() => ok(), { output });
    expect(exitCode).toBe(22);
    expect(readFileSync(output, "utf8")).toBe("someone else's");
    expect(readFileSync(`${output}.part`)).toEqual(whole);
    expect(stderr).toHaveLength(1);
    const kept = /appeared .*whole, checked export is at .*appeared-copy\.ndjson\.part/;
    expect(stderr[0]).toMatch(kept);
  });

  it("keeps the checked file at .part when the copy fails too", async () => {
    vi.mocked(linkSync).mockImplementationOnce(() => {
      throw fsError("EPERM");
    });
    vi.mocked(copyFileSync).mockImplementationOnce(() => {
      throw fsError("ENOSPC");
    });
    const { exitCode, output, stderr } = await download(() => ok());
    expect(exitCode).toBe(22);
    expect(existsSync(output)).toBe(false);
    expect(readFileSync(`${output}.part`)).toEqual(whole);
    expect(stderr[0]).toMatch(/could not be put at .*ENOSPC.*whole, checked export is at/);
  });

  it("refuses an --output whose path runs through a file, before any request", async () => {
    const file = join(SCRATCH, "a-file");
    writeFileSync(file, "x");
    const { exitCode, sent, stderr } = await download(() => ok(), {
      output: join(file, "x.ndjson"),
    });
    expect(exitCode).toBe(22);
    expect(sent).toHaveLength(0);
    expect(stderr).toHaveLength(1);
    expect(stderr[0]).toMatch(/cannot be used: a part of its path is a file, not a directory/);
  });

  it("never leaves the .part as a link to the file it wrote", async () => {
    const { output } = await download(() => ok());
    expect(lstatSync(output).isFile()).toBe(true);
    expect(statSync(output).nlink).toBe(1);
  });

  it("refuses an address that is not the wallet key's own, before any request", async () => {
    const other = new Wallet(`0x${"c6".repeat(32)}`).address;
    const { exitCode, sent, output } = await download(() => ok(), { address: other });
    expect(exitCode).toBe(22);
    expect(sent).toHaveLength(0);
    nothingLeft(output);
  });

  it("refuses to overwrite a file already at --output", async () => {
    const output = join(SCRATCH, "already.ndjson");
    writeFileSync(output, "mine");
    const { exitCode, sent } = await download(() => ok(), { output });
    expect(exitCode).toBe(22);
    expect(sent).toHaveLength(0);
    expect(readFileSync(output, "utf8")).toBe("mine");
  });

  it.each([
    [401, {}, "", /clock/],
    [429, { "retry-after": "30" }, '{"error":"export-running"}', /already running.*30 seconds/],
    [429, { "retry-after": "30" }, '{"error":"exports-busy"}', /as many exports.*30 seconds/],
    [429, { "retry-after": "1200" }, '{"error":"export-limit"}', /hour.*1200 seconds/],
    [429, {}, '{"error":"rate limited"}', /too many requests.*later/],
    [503, {}, '{"error":"log-not-open"}', /503/],
    [500, {}, '{"error":"internal"}', /HTTP 500/],
  ])("exits 22 on HTTP %i with one line that says why", async (status, headers, body, why) => {
    const answer = () => new Response(body === "" ? null : body, { status, headers });
    const { exitCode, output, stderr } = await download(answer);
    expect(exitCode).toBe(22);
    nothingLeft(output);
    expect(stderr).toHaveLength(1);
    expect(stderr[0]).toMatch(why);
    expect(stderr[0]).not.toContain("\n");
  });

  it("exits 22 when the API cannot be reached", async () => {
    const { exitCode, output, stderr } = await download(() => {
      throw new TypeError("fetch failed");
    });
    expect(exitCode).toBe(22);
    nothingLeft(output);
    expect(stderr[0]).toMatch(/could not reach https:\/\/api\.stasho\.xyz/);
  });
});
