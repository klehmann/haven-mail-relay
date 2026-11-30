import assert from "node:assert/strict";
import { test } from "node:test";

import { checkTarget, isPublicHostname, originAllowed, readPolicy } from "../src/policy.ts";

test("default ports, never 25", () => {
  const policy = readPolicy({ ALLOWED_PORTS: "25, 993" });
  assert.deepEqual([...policy.ports], [993]);
  assert.deepEqual([...readPolicy({}).ports], [143, 993, 465, 587, 443]);
});

test("public host names only", () => {
  for (const host of ["imap.gmx.net", "mail.example.co.uk"]) assert.ok(isPublicHostname(host), host);
  for (const host of ["localhost", "10.0.0.1", "::1", "printer", "nas.local", "mail.corp.internal", "-bad.example.com", "x.lan"]) {
    assert.ok(!isPublicHostname(host), host);
  }
});

test("host list with wildcards", () => {
  const policy = readPolicy({ ALLOWED_HOSTS: "imap.gmx.net, *.example.com" });
  assert.deepEqual(checkTarget(policy, "imap.gmx.net", 993), { ok: true });
  assert.deepEqual(checkTarget(policy, "mail.example.com", 587), { ok: true });
  assert.equal(checkTarget(policy, "example.com", 993).ok, false);
  assert.equal(checkTarget(policy, "imap.gmail.com", 993).ok, false);
  assert.equal(checkTarget(policy, "mail.example.com", 25).ok, false);
});

test("loopback only when allowed", () => {
  const policy = readPolicy({ ALLOWED_PORTS: "10993" });
  assert.equal(checkTarget(policy, "localhost", 10993).ok, false);
  assert.equal(checkTarget(policy, "localhost", 10993, true).ok, true);
});

test("origins", () => {
  assert.ok(originAllowed(readPolicy({}), null));
  const policy = readPolicy({ ALLOWED_ORIGINS: "https://haven.example.com/" });
  assert.ok(originAllowed(policy, "https://haven.example.com"));
  assert.ok(!originAllowed(policy, "https://evil.example"));
  assert.ok(!originAllowed(policy, null));
});
