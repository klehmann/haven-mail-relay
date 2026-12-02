import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { test } from "node:test";

import { publicKeysOf, verifyTicket } from "../src/tickets.ts";

/** Issues a ticket the way MindooDB's src/server/relayTickets.ts does. */
function issue(privateKey: ReturnType<typeof generateKeyPairSync>["privateKey"], payload: object): string {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  return `${body}.${sign(null, Buffer.from(body), privateKey).toString("base64url")}`;
}

function keys() {
  const pair = generateKeyPairSync("ed25519");
  const spki = pair.publicKey.export({ format: "der", type: "spki" });
  return { ...pair, raw: Buffer.from(spki.subarray(spki.length - 32)).toString("base64") };
}

const now = Date.UTC(2026, 11, 2, 12);
const valid = (extra = {}) => ({ v: 1, aud: "mindoo-mail-relay", tid: "acme", sub: "ab", iat: now / 1000, exp: now / 1000 + 300, ...extra });

test("accepts a ticket signed by a configured server key", async () => {
  const server = keys();
  const payload = await verifyTicket(issue(server.privateKey, valid()), publicKeysOf(` x , ${server.raw}`), now);
  assert.equal(payload?.tid, "acme");
});

test("refuses foreign keys, expiry, wrong audience and garbage", async () => {
  const server = keys();
  const other = keys();
  assert.equal(await verifyTicket(issue(other.privateKey, valid()), [server.raw], now), null);
  assert.equal(await verifyTicket(issue(server.privateKey, valid({ exp: now / 1000 - 1 })), [server.raw], now), null);
  assert.equal(await verifyTicket(issue(server.privateKey, valid({ aud: "other" })), [server.raw], now), null);
  assert.equal(await verifyTicket("nope", [server.raw], now), null);
  assert.equal(await verifyTicket(undefined, [server.raw], now), null);
  assert.equal(await verifyTicket(issue(server.privateKey, valid()), [], now), null);
});
