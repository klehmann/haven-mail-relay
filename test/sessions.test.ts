import assert from "node:assert/strict";
import { test } from "node:test";

import { issueSession, verifySession, verifyTurnstile } from "../src/sessions.ts";

const key = "test-session-key-0123456789";

test("a session opens tunnels until it expires", async () => {
  const now = Date.UTC(2026, 11, 2, 12);
  const { session, expiresAt } = await issueSession(key, 30, now);
  assert.equal(expiresAt, now + 30 * 60_000);
  assert.ok(await verifySession(session, key, now + 60_000));
  assert.equal(await verifySession(session, key, now + 31 * 60_000), null);
});

test("tampered sessions, other keys and garbage are refused", async () => {
  const { session } = await issueSession(key);
  const [body, mac] = session.split(".");
  const longer = Buffer.from(
    JSON.stringify({ ...JSON.parse(Buffer.from(body!, "base64url").toString()), exp: 9999999999 }),
  ).toString("base64url");
  assert.equal(await verifySession(`${longer}.${mac}`, key), null);
  assert.equal(await verifySession(session, "another-key-0123456789"), null);
  assert.equal(await verifySession("x.y", key), null);
  assert.equal(await verifySession(session, undefined), null);
});

test("siteverify gets secret, token and IP, and its answer is passed on", async () => {
  let sent: FormData | null = null;
  const fake = (async (_url: string, init: RequestInit) => {
    sent = init.body as FormData;
    return new Response(JSON.stringify({ success: true, hostname: "haven.example.com" }));
  }) as unknown as typeof fetch;
  const result = await verifyTurnstile("secret", "token", "203.0.113.5", fake);
  assert.equal(result.success, true);
  assert.equal(sent!.get("remoteip"), "203.0.113.5");
  assert.equal(sent!.get("response"), "token");
});
