/** Holds one IMAP connection open and idle for IDLE_MINUTES, then checks it still answers. */
import { relaySockets } from "../client/relaySockets.ts";

const sockets = relaySockets({ url: process.env.RELAY_URL!, token: process.env.RELAY_TOKEN! });
const minutes = Number(process.env.IDLE_MINUTES ?? 6);
const started = Date.now();
const elapsed = () => `${((Date.now() - started) / 60000).toFixed(1)} min`;
const dec = new TextDecoder();
const s = await sockets.connect({ host: process.env.IDLE_HOST ?? "imap.gmail.com", port: 993, tls: true });
console.log("greeting", dec.decode((await s.read())!).trim().slice(0, 40));
// The next read either sees the connection end early or the CAPABILITY answer.
const next = s.read().then((chunk) => {
  if (!chunk) {
    console.log(`FAIL ${process.env.IDLE_HOST ?? "imap.gmail.com"} closed after ${elapsed()}`);
    process.exit(1);
  }
  console.log(`PASS ${process.env.IDLE_HOST ?? "imap.gmail.com"} still alive after ${elapsed()}: ${dec.decode(chunk).slice(0, 40)}`);
  process.exit(0);
});
await new Promise((resolve) => setTimeout(resolve, minutes * 60_000));
await s.write(new TextEncoder().encode("a1 CAPABILITY\r\n"));
await Promise.race([next, new Promise((resolve) => setTimeout(resolve, 15_000))]);
console.log(`FAIL no answer after ${elapsed()}`);
process.exit(1);
