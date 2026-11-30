/** Like e2e-idle, but sends "NOOP" every NOOP_MINUTES (as an IMAP IDLE loop would re-issue IDLE). */
import { relaySockets } from "../client/relaySockets.ts";

const sockets = relaySockets({ url: process.env.RELAY_URL!, token: process.env.RELAY_TOKEN! });
const host = process.env.IDLE_HOST ?? "imap.gmail.com";
const total = Number(process.env.IDLE_MINUTES ?? 10);
const every = Number(process.env.NOOP_MINUTES ?? 3);
const started = Date.now();
const elapsed = () => `${((Date.now() - started) / 60000).toFixed(1)} min`;
const dec = new TextDecoder();
const s = await sockets.connect({ host, port: 993, tls: true });
await s.read();
let n = 0;
for (;;) {
  const chunk = await Promise.race([s.read(), new Promise<"tick">((resolve) => setTimeout(() => resolve("tick"), every * 60_000))]);
  if (chunk === null) {
    console.log(`FAIL ${host} closed after ${elapsed()}`);
    process.exit(1);
  }
  if (chunk === "tick") {
    if (Date.now() - started > total * 60_000) break;
    await s.write(new TextEncoder().encode(`n${++n} NOOP\r\n`));
    continue;
  }
  void dec;
}
await s.write(new TextEncoder().encode("z CAPABILITY\r\n"));
const answer = await Promise.race([s.read(), new Promise((resolve) => setTimeout(() => resolve(null), 15_000))]);
console.log(answer ? `PASS ${host} alive after ${elapsed()} with NOOP every ${every} min` : `FAIL ${host} no answer after ${elapsed()}`);
process.exit();
