/**
 * Against a deployed relay: public IMAP/SMTP servers (TLS and STARTTLS),
 * CalDAV over relayFetch, and a large HTTPS download for throughput and
 * CPU time.  RELAY_URL=wss://…/v1/tunnel RELAY_TOKEN=… npx tsx test/e2e-remote.ts
 * (or RELAY_SESSION=… with a session from a Turnstile check instead of RELAY_TOKEN;
 * RELAY_ORIGIN=https://… for a relay with ALLOWED_ORIGINS)
 */
import { createHash } from "node:crypto";

import NodeWebSocket from "ws";

import { relayFetch } from "../client/relayFetch.ts";
import { relaySockets, type TcpSocket } from "../client/relaySockets.ts";

const origin = process.env.RELAY_ORIGIN;
const WithOrigin = origin
  ? (class extends NodeWebSocket {
      constructor(url: string | URL) {
        super(url, { origin });
      }
    } as unknown as typeof WebSocket)
  : undefined;
const sockets = relaySockets({
  url: process.env.RELAY_URL!,
  ...(WithOrigin ? { WebSocket: WithOrigin } : {}),
  ...(process.env.RELAY_SESSION
    ? { session: async () => process.env.RELAY_SESSION! }
    : { token: process.env.RELAY_TOKEN! }),
});
const enc = new TextEncoder();
const dec = new TextDecoder();

async function readUntil(socket: TcpSocket, pattern: RegExp): Promise<string> {
  let text = "";
  while (!pattern.test(text)) {
    const chunk = await socket.read();
    if (!chunk) break;
    text += dec.decode(chunk);
  }
  return text;
}
function report(name: string, ok: boolean, detail: string, ms: number) {
  console.log(`${ok ? "PASS" : "FAIL"} ${name} (${ms} ms): ${detail.replace(/\s+/g, " ").slice(0, 110)}`);
  if (!ok) process.exitCode = 1;
}
async function timed(name: string, run: () => Promise<[boolean, string]>) {
  const start = Date.now();
  try {
    const [ok, detail] = await run();
    report(name, ok, detail, Date.now() - start);
  } catch (error) {
    report(name, false, (error as Error).message, Date.now() - start);
  }
}

for (const host of ["imap.gmx.net", "imap.gmail.com", "outlook.office365.com"]) {
  await timed(`IMAP TLS ${host}:993`, async () => {
    const s = await sockets.connect({ host, port: 993, tls: true });
    const greeting = await readUntil(s, /\r\n/);
    await s.write(enc.encode("a1 CAPABILITY\r\n"));
    const caps = await readUntil(s, /a1 OK/);
    await s.close();
    return [/^\* OK/.test(greeting) && /IMAP4/.test(caps), greeting.trim()];
  });
}
await timed("IMAP STARTTLS imap.gmx.net:143", async () => {
  const s = await sockets.connect({ host: "imap.gmx.net", port: 143, tls: false });
  await readUntil(s, /\r\n/);
  await s.write(enc.encode("a1 STARTTLS\r\n"));
  const ok = await readUntil(s, /a1 /);
  await s.startTls();
  await s.write(enc.encode("a2 CAPABILITY\r\n"));
  const caps = await readUntil(s, /a2 OK/);
  await s.close();
  return [/a1 OK/.test(ok) && /AUTH=/.test(caps), caps.split("\r\n")[0]!];
});
await timed("SMTP STARTTLS mail.gmx.net:587", async () => {
  const s = await sockets.connect({ host: "mail.gmx.net", port: 587, tls: false });
  await readUntil(s, /^220 /m);
  await s.write(enc.encode("EHLO haven.test\r\n"));
  await readUntil(s, /^250 /m);
  await s.write(enc.encode("STARTTLS\r\n"));
  await readUntil(s, /^220 /m);
  await s.startTls();
  await s.write(enc.encode("EHLO haven.test\r\n"));
  const ehlo = await readUntil(s, /^250 /m);
  await s.close();
  return [/AUTH/.test(ehlo), ehlo.split("\r\n").filter((l) => /AUTH/.test(l)).join(" ")];
});
await timed("SMTP TLS smtp.gmail.com:465", async () => {
  const s = await sockets.connect({ host: "smtp.gmail.com", port: 465, tls: true });
  const greeting = await readUntil(s, /^220 /m);
  await s.close();
  return [/^220 /.test(greeting), greeting.trim()];
});
await timed("SMTP STARTTLS smtp.office365.com:587", async () => {
  const s = await sockets.connect({ host: "smtp.office365.com", port: 587, tls: false });
  await readUntil(s, /^220 /m);
  await s.write(enc.encode("EHLO haven.test\r\n"));
  await readUntil(s, /^250 /m);
  await s.write(enc.encode("STARTTLS\r\n"));
  await readUntil(s, /^220 /m);
  await s.startTls();
  await s.write(enc.encode("EHLO haven.test\r\n"));
  const ehlo = await readUntil(s, /^250 /m);
  await s.close();
  return [/AUTH/.test(ehlo), ehlo.split("\r\n").filter((l) => /AUTH/.test(l)).join(" ")];
});

const tunnelFetch = relayFetch(sockets);
await timed("CalDAV PROPFIND caldav.gmx.net", async () => {
  const response = await tunnelFetch("https://caldav.gmx.net/", { method: "PROPFIND", headers: { Depth: "0", "Content-Type": "application/xml" }, body: '<?xml version="1.0"?><d:propfind xmlns:d="DAV:"><d:prop><d:current-user-principal/></d:prop></d:propfind>' });
  return [response.status === 401, `${response.status} ${response.headers.get("www-authenticate") ?? ""}`];
});

for (const file of (process.env.FILES ?? "10Mb.dat").split(",")) {
  await timed(`HTTPS download ${file} via tunnel`, async () => {
    const start = Date.now();
    const viaTunnel = new Uint8Array(await (await tunnelFetch(`https://proof.ovh.net/files/${file}`)).arrayBuffer());
    const seconds = (Date.now() - start) / 1000;
    const direct = new Uint8Array(await (await fetch(`https://proof.ovh.net/files/${file}`)).arrayBuffer());
    const same = createHash("sha256").update(viaTunnel).digest("hex") === createHash("sha256").update(direct).digest("hex");
    return [same && viaTunnel.length > 0, `${(viaTunnel.length / 1e6).toFixed(1)} MB in ${seconds.toFixed(1)} s = ${(viaTunnel.length / 1e6 / seconds).toFixed(2)} MB/s, sha256 ${same ? "identical" : "DIFFERENT"}`];
  });
}
process.exit();
