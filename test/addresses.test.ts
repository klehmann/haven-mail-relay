import assert from "node:assert/strict";
import { test } from "node:test";

import { isPublicAddress } from "../src/node/addresses.ts";

test("public addresses pass", () => {
  for (const address of ["8.8.8.8", "3.15.192.176", "212.227.17.168", "2a00:1450:4001:80b::200e", "2606:4700::6810:84e5"]) {
    assert.equal(isPublicAddress(address), true, address);
  }
});

test("private, local and special addresses are refused", () => {
  for (const address of [
    "10.0.0.1", "127.0.0.1", "0.0.0.0", "100.64.1.1", "169.254.169.254", "172.16.0.1", "172.31.255.255",
    "192.168.1.1", "192.0.2.1", "198.18.0.1", "203.0.113.5", "224.0.0.1", "255.255.255.255",
    "::", "::1", "fdaa:0:1::3", "fc00::1", "fe80::1", "ff02::1", "2001:db8::1", "64:ff9b::a00:1",
    "::ffff:10.0.0.1", "::ffff:127.0.0.1", "localhost", "not-an-ip",
  ]) {
    assert.equal(isPublicAddress(address), false, address);
  }
  assert.equal(isPublicAddress("::ffff:8.8.8.8"), true);
});
