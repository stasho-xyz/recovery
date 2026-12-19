import { describe, expect, it } from "vitest";
import { groupAmendChains } from "../src/amend-chain.js";
import { stashoContent } from "../src/stasho-record.js";
import { bindContent, filterTrusted } from "../src/trust.js";
import { DELEGATE, WALLET, signedBody, signedMessage } from "./helpers/signed-message.js";

const ALICE = WALLET.address;
const CREATION = "c8".repeat(32);
const H = "a6".repeat(32);
const amendContent = {
  deploymentId: "deploy_a",
  projectId: "proj_a",
  schemaVersion: 4,
  public: { status: "live" },
  attachment: H,
};
const projectMap = {
  proj_a: { id: "proj_a", schemaVersion: 3, public: { name: "site" }, attachment: H },
};

/** A version 2 body: `fields` in the order given, written as `JSON.stringify` writes them. */
const v2 = (fields: Record<string, unknown>): string =>
  JSON.stringify({ format: "stasho-record/2", ...fields });

const v2Amend = v2({
  owner: ALICE,
  time: 1797423669708,
  class: "deployment-amend",
  ref: CREATION,
  act: { agentKey: "ak_5HgQ39uTOf0" },
  content: amendContent,
});

describe("stashoContent", () => {
  it("reads a version 2 amend as the tool's message content", () => {
    expect(stashoContent(v2Amend)).toEqual({
      address: ALICE,
      type: "amend",
      ref: CREATION,
      content: amendContent,
      time: 1797423669.708,
    });
  });

  it("reads a version 2 project as today's projects aggregate, the map unwrapped", () => {
    const content = { projects: projectMap };
    const body = v2({ owner: ALICE, time: 1797423669000, class: "project", content });
    expect(stashoContent(body, "AGGREGATE")).toEqual({
      address: ALICE,
      key: "projects",
      content: projectMap,
      time: 1797423669,
    });
  });

  it("answers null for a body that is not version 2", () => {
    const today = JSON.stringify({ address: ALICE, key: "projects", content: {}, time: 1 });
    expect(stashoContent(today)).toBeNull();
    expect(stashoContent(JSON.stringify({ owner: ALICE, format: "stasho-record/2" }))).toBeNull();
    expect(stashoContent("not json")).toBeNull();
    expect(stashoContent("[1]")).toBeNull();
    expect(stashoContent("null")).toBeNull();
  });

  it("refuses an unknown format, naming it", () => {
    const body = JSON.stringify({ format: "stasho-record/3", owner: ALICE });
    expect(() => stashoContent(body)).toThrow(/stasho-record\/3/);
  });

  const content = amendContent;
  const base = { owner: ALICE, time: 1797423669708, class: "deployment", content };
  const refused: [string, string, RegExp][] = [
    ["an unknown field", v2({ ...base, extra: 1 }), /unknown field "extra"/],
    [
      "fields out of order",
      v2({ time: 1, owner: ALICE, class: "deployment", content: {} }),
      /out of order/,
    ],
    ["no content", v2({ owner: ALICE, time: 1, class: "deployment" }), /no content/],
    ["an owner that is no address", v2({ ...base, owner: "alice" }), /owner/],
    ["a time in seconds", v2({ ...base, time: 1797423669.708 }), /time/],
    ["a negative time", v2({ ...base, time: -1 }), /time/],
    ["a time as a string", v2({ ...base, time: "1" }), /time/],
    ["an unknown class", v2({ ...base, class: "nope" }), /no version 2 class/],
    ["a class signed in today's shape only", v2({ ...base, class: "permissions" }), /class/],
    [
      "a ref on a deployment",
      v2({ owner: ALICE, time: 1, class: "deployment", ref: CREATION, content: {} }),
      /has a ref/,
    ],
    [
      "a ref in upper case",
      v2({ owner: ALICE, time: 1, class: "deployment-amend", ref: "C8".repeat(32), content: {} }),
      /ref is not 64 lowercase hex/,
    ],
    [
      "an act with another member",
      v2({ owner: ALICE, time: 1, class: "deployment", act: { agentKey: "ak_x", by: 1 }, content }),
      /act/,
    ],
    [
      "an empty act",
      v2({ owner: ALICE, time: 1, class: "deployment", act: {}, content: {} }),
      /act/,
    ],
    [
      "an act that is no object",
      v2({ owner: ALICE, time: 1, class: "deployment", act: "ak_x", content: {} }),
      /act/,
    ],
    [
      "an agent key that is no key id",
      v2({ owner: ALICE, time: 1, class: "deployment", act: { agentKey: 7 }, content: {} }),
      /agentKey/,
    ],
    ["a content that is no object", v2({ ...base, content: [1] }), /content is not an object/],
    [
      "a project map directly in content",
      v2({ ...base, class: "project", content: projectMap }),
      /projects/,
    ],
    [
      "projects beside another field",
      v2({ ...base, class: "project", content: { projects: projectMap, x: 1 } }),
      /projects/,
    ],
    [
      "projects that is no object",
      v2({ ...base, class: "project", content: { projects: [] } }),
      /projects/,
    ],
    ["a body not in canonical form", v2Amend.replace(`"owner"`, ` "owner"`), /canonical/],
  ];
  it.each(refused)("refuses a version 2 body with %s", (_name, body, reason) => {
    expect(() => stashoContent(body)).toThrow(reason);
  });

  it("refuses a class written with the other envelope type, when the type is known", () => {
    expect(stashoContent(v2Amend, "POST")).not.toBeNull();
    expect(() => stashoContent(v2Amend, "AGGREGATE")).toThrow(/not written as a AGGREGATE/);
  });
});

describe("bindContent and filterTrusted on version 2", () => {
  it("binds a version 2 body to the tool's content", async () => {
    const amend = await signedBody(DELEGATE, "POST", v2Amend);
    expect(bindContent(amend)).toEqual({ content: stashoContent(v2Amend) });
  });

  it("refuses an unknown format as untrusted", async () => {
    const body = v2Amend.replace("stasho-record/2", "stasho-record/3");
    const msg = await signedBody(DELEGATE, "POST", body);
    const { trusted, warnings } = filterTrusted([msg], ALICE);
    expect(trusted).toEqual([]);
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatchObject({ code: "UNTRUSTED_MESSAGE", messageHash: msg.item_hash });
    expect(warnings[0]?.detail).toMatch(/stasho-record\/3/);
  });

  it("refuses a malformed version 2 body as untrusted, naming the reason", async () => {
    const msg = await signedBody(DELEGATE, "AGGREGATE", v2Amend);
    const { trusted, warnings } = filterTrusted([msg], ALICE);
    expect(trusted).toEqual([]);
    expect(warnings[0]?.detail).toBe(
      `${msg.item_hash}: stasho record: class deployment-amend is not written as a AGGREGATE`,
    );
  });

  it("chains a today-shaped creation and its version 2 amend", async () => {
    const creationToday = await signedMessage(DELEGATE, {
      type: "POST",
      channel: "STASHO_CHANNEL_V1",
      content: {
        address: ALICE,
        type: "aleph-cloud-deployment",
        content: { ...amendContent, public: { status: "pinning" } },
        time: 1797423600,
      },
    });
    const amendV2 = await signedBody(
      DELEGATE,
      "POST",
      v2({
        owner: ALICE,
        time: 1797423669708,
        class: "deployment-amend",
        ref: creationToday.item_hash,
        content: amendContent,
      }),
    );
    const { trusted, warnings } = filterTrusted([creationToday, amendV2], ALICE);
    expect(warnings).toEqual([]);
    const chains = groupAmendChains(trusted);
    expect(chains.get("deploy_a")?.item_hash).toBe(amendV2.item_hash);
    expect(chains.get("deploy_a")?.content.content).toEqual(amendContent);
  });
});
