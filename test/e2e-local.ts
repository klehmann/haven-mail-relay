/**
 * End-to-end against the local Stalwart (mail-testenv) through `wrangler dev`:
 * the facade's own IMAP and SMTP code over relaySockets, TLS in the client.
 *   RELAY_URL=ws://127.0.0.1:8797/v1/tunnel RELAY_TOKEN=… node test/e2e-local.ts
 */
import { readFileSync } from "node:fs";

import { ImapConnection } from "../../mindoomail-bridge/packages/facade/src/imap/client.ts";
import { createSocketSmtpDriver } from "../../mindoomail-bridge/packages/facade/src/smtp/client.ts";
import { relaySockets } from "../client/relaySockets.ts";

const url = process.env.RELAY_URL ?? "ws://127.0.0.1:8797/v1/tunnel";
const token = process.env.RELAY_TOKEN!;
const pem = readFileSync(new URL("./stalwart-local.pem", import.meta.url), "utf8");
const sockets = relaySockets({ url, token, extraRootCertificates: [pem] });

function step(name: string, ok: boolean, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? `: ${detail}` : ""}`);
  if (!ok) process.exitCode = 1;
}
async function expectError(name: string, run: () => Promise<unknown>, pattern: RegExp) {
  try {
    await run();
    step(name, false, "no error");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    step(name, pattern.test(message), message);
  }
}

// 1. IMAP over implicit TLS, login, LIST, SELECT
const subject = `relay test ${Date.now()}`;
{
  const imap = await ImapConnection.connect(sockets, { host: "localhost", port: 10993, tls: true, user: "ada@test.local", password: "ada-test-pw" });
  step("IMAP TLS login", true, [...imap.capabilities].slice(0, 6).join(" "));
  const list = await imap.command('LIST "" "*"');
  step("IMAP LIST", list.untagged.length > 0, `${list.untagged.length} mailboxes`);
  await imap.logout();
}

// 2. SMTP submission over implicit TLS (465 → local 10465), Ada → Grace
{
  const smtp = createSocketSmtpDriver(sockets);
  const backend = { smtp: { host: "localhost", port: 10465, tls: true }, allowPrivate: true, allowedHosts: ["localhost"] } as never;
  await smtp.sendRaw!(backend, { user: "ada@test.local", password: "ada-test-pw" } as never, { from: "ada@test.local", to: ["grace@test.local"] },
    new TextEncoder().encode(`From: ada@test.local\r\nTo: grace@test.local\r\nSubject: ${subject}\r\n\r\nvia haven-mail-relay\r\n`));
  step("SMTP TLS send", true);
}

// 3. STARTTLS (local 10025 offers STARTTLS but no AUTH): the upgrade must work, then login is refused
await expectError("SMTP STARTTLS upgrade", async () => {
  const smtp = createSocketSmtpDriver(sockets);
  const backend = { smtp: { host: "localhost", port: 10025, tls: false }, allowPrivate: true, allowedHosts: ["localhost"] } as never;
  await smtp.sendRaw!(backend, { user: "ada@test.local", password: "x" } as never, { from: "a@test.local", to: ["b@test.local"] }, new Uint8Array([65]));
}, /offers no login/);

// 4. Grace finds the message
{
  await new Promise((resolve) => setTimeout(resolve, 1500));
  const imap = await ImapConnection.connect(sockets, { host: "localhost", port: 10993, tls: true, user: "grace@test.local", password: "grace-test-pw" });
  await imap.command("SELECT INBOX");
  const search = await imap.command(`UID SEARCH SUBJECT "${subject}"`);
  const hits = search.untagged.find((line) => line.name === "SEARCH")?.values.length ?? 0;
  step("Grace received it", hits === 1, `${hits} hit(s)`);
  await imap.logout();
}

// 5. Certificate checks: wrong host name, unknown CA, bad token, forbidden port/host
await expectError("wrong host name rejected", () => relaySockets({ url, token, extraRootCertificates: [pem] }).connect({ host: "127.0.0.1", port: 10993, tls: true }), /not for host/);
await expectError("unknown CA rejected", () => relaySockets({ url, token }).connect({ host: "localhost", port: 10993, tls: true }), /issuer|verif|Missing/i);
await expectError("bad token refused", () => relaySockets({ url, token: "wrong-token-wrong-token" }).connect({ host: "localhost", port: 10993, tls: true }), /invalid token/);
await expectError("port 25 refused", () => sockets.connect({ host: "smtp.gmail.com", port: 25, tls: false }), /port 25 is not allowed/);
await expectError("IP literal refused", () => sockets.connect({ host: "10.0.0.1", port: 993, tls: true }), /not a public host/);
await expectError("internal name refused", () => sockets.connect({ host: "mail.corp.internal", port: 993, tls: true }), /not a public host/);
process.exit();
