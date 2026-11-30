/**
 * A server that presents a certificate for "localhost" signed by an ordinary
 * (non-CA) leaf certificate. @reclaimprotocol/tls alone accepts it; the
 * relay client must refuse. Control: the same key with an honest chain works.
 */
import { readFileSync } from "node:fs";
import tls from "node:tls";

import { loadX509FromPem, makeTLSClient } from "@reclaimprotocol/tls";
import { relaySockets } from "../client/relaySockets.ts";

const dir = new URL("./certs/", import.meta.url);
const read = (name: string) => readFileSync(new URL(name, dir), "utf8");
const url = process.env.RELAY_URL ?? "ws://127.0.0.1:8797/v1/tunnel";
const token = process.env.RELAY_TOKEN!;

function serve(port: number, cert: string) {
  return new Promise<tls.Server>((resolve) => {
    const server = tls.createServer({ key: read("victim.key"), cert }, (socket) => {
      socket.on("error", () => undefined);
      socket.end("* OK hello\r\n");
    });
    server.on("tlsClientError", () => undefined);
    server.listen(port, "127.0.0.1", () => resolve(server));
  });
}
const forged = await serve(10443, read("forged.pem") + read("attacker.pem"));
const honest = await serve(10444, read("honest.pem"));
const root = read("root.pem");

async function attempt(port: number, label: string, expectOk: boolean) {
  try {
    const socket = await relaySockets({ url, token, extraRootCertificates: [root] }).connect({ host: "localhost", port, tls: true });
    const line = new TextDecoder().decode((await socket.read()) ?? new Uint8Array());
    await socket.close();
    console.log(`${expectOk ? "PASS" : "FAIL"} ${label}: connected, read ${JSON.stringify(line.trim())}`);
    if (!expectOk) process.exitCode = 1;
  } catch (error) {
    console.log(`${expectOk ? "FAIL" : "PASS"} ${label}: ${(error as Error).message}`);
    if (expectOk) process.exitCode = 1;
  }
}

// Show the library gap directly: plain makeTLSClient over a local TCP socket.
await new Promise<void>((resolve) => {
  import("node:net").then(({ default: netmod }) => {
    const sock = netmod.connect(10443, "127.0.0.1");
    const client = makeTLSClient({
      host: "localhost", rootCAs: [loadX509FromPem(root)], logger: { trace() {}, debug() {}, info() {}, warn() {}, error() {} } as never,
      write: ({ header, content }) => { sock.write(header); sock.write(content); },
      onHandshake: () => { console.log("INFO library alone accepts the forged chain (no basicConstraints check)"); sock.destroy(); resolve(); },
      onTlsEnd: (error) => { console.log("INFO library alone rejects:", error?.message); resolve(); },
    });
    sock.on("data", (data) => client.handleReceivedBytes(new Uint8Array(data)).catch(() => undefined));
    sock.on("connect", () => client.startHandshake());
  });
});

await attempt(10444, "honest chain accepted", true);
await attempt(10443, "forged chain (non-CA issuer) rejected", false);
forged.close();
honest.close();
process.exit();
