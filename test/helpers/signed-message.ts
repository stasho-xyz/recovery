import { createHash } from "node:crypto";
import { Wallet } from "ethers";
import type { AlephMessage } from "../../src/types.js";

export const WALLET = new Wallet(`0x${"11".repeat(32)}`);
export const DELEGATE = new Wallet(`0x${"33".repeat(32)}`);
export const SESSION_KEY = new Wallet(`0x${"44".repeat(32)}`);

/** A signed STORE or FORGET: its content has no `content` of its own. */
export interface SignedRawMessage {
  type: "STORE" | "FORGET";
  channel: string;
  chain: string;
  sender: string;
  signature: string;
  item_hash: string;
  item_content: string;
  content: Record<string, unknown>;
}

export async function signedMessage(
  signer: Wallet,
  msg: { type: "AGGREGATE" | "POST"; channel: string; content: AlephMessage["content"] },
): Promise<AlephMessage>;
export async function signedMessage(
  signer: Wallet,
  msg: { type: "STORE" | "FORGET"; channel: string; content: Record<string, unknown> },
): Promise<SignedRawMessage>;
export async function signedMessage(
  signer: Wallet,
  msg: { type: string; channel: string; content: object },
): Promise<object> {
  const item_content = JSON.stringify(msg.content);
  return {
    type: msg.type,
    channel: msg.channel,
    ...(await signedFields(signer, msg.type, item_content)),
    item_content,
    content: msg.content,
  };
}

/**
 * A signed message whose `item_content` is `body` exactly (a version 2 body, say); its listed
 * `content` is the body parsed, as a CCN lists it.
 */
export async function signedBody(
  signer: Wallet,
  type: "AGGREGATE" | "POST",
  body: string,
  channel = "STASHO_CHANNEL_V1",
): Promise<AlephMessage> {
  return {
    type,
    channel,
    ...(await signedFields(signer, type, body)),
    item_content: body,
    content: JSON.parse(body) as AlephMessage["content"],
  };
}

async function signedFields(signer: Wallet, type: string, body: string) {
  const chain = "ETH";
  const item_hash = createHash("sha256").update(body, "utf8").digest("hex");
  const sender = signer.address;
  const signature = await signer.signMessage([chain, sender, type, item_hash].join("\n"));
  return { chain, sender, signature, item_hash };
}

/**
 * One export line for `m`, shaped as the CCN's `/api/v0/messages.json` lists it: the message
 * plus `item_type`, `time`, `size` and the confirmation fields.
 */
export function exportLine(m: AlephMessage | SignedRawMessage, time = 1712620000): string {
  return JSON.stringify({
    chain: m.chain,
    channel: m.channel,
    confirmations: [],
    confirmed: false,
    content: m.content,
    item_content: m.item_content,
    item_hash: m.item_hash,
    item_type: "inline",
    sender: m.sender,
    signature: m.signature,
    size: m.item_content?.length ?? 0,
    time,
    type: m.type,
  });
}
