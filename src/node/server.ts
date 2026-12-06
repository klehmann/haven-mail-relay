/**
 * Haven Mail Relay as a Node server, for hosts outside Cloudflare (Fly.io,
 * Docker, any VM). Same protocol and configuration as the Worker (`relay.ts`),
 * read from environment variables. Unlike the Worker it can reach mail
 * servers that sit behind Cloudflare.
 *
 * Differences to the Worker:
 * - TCP comes from `node:net`; every resolved address must be public
 *   (`addresses.ts`), so a public name cannot point the relay into a private
 *   network.
 * - The rate limit is a counter per key and minute in this process
 *   (`RELAY_RATE_LIMIT_PER_MINUTE`, default 60, 0 = off).
 * - The client IP comes from `Fly-Client-IP`, or from `X-Forwarded-For` when
 *   `TRUST_PROXY=1`, else from the socket.
 */
import { lookup } from "node:dns/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { connect as tcpConnect, type Socket } from "node:net";
import { Duplex } from "node:stream";

import { WebSocketServer } from "ws";

import { ConnectError, handleRequest, runTunnel, tunnelRefusal, VERSION, type Env, type Platform } from "../relay.ts";
import { isPublicAddress } from "./addresses.ts";

const env = process.env as Env & {
  PORT?: string;
  RELAY_RATE_LIMIT_PER_MINUTE?: string;
  TRUST_PROXY?: string;
};

/** Fixed one-minute windows per key. */
function memoryLimiter(perMinute: number): Platform["limited"] {
  const counts = new Map<string, number>();
  let window = Math.floor(Date.now() / 60_000);
  return async (key) => {
    const now = Math.floor(Date.now() / 60_000);
    if (now !== window) {
      counts.clear();
      window = now;
    }
    const count = (counts.get(key) ?? 0) + 1;
    counts.set(key, count);
    return count > perMinute;
  };
}

function openSocket(address: string, port: number): Promise<Socket> {
  return new Promise((resolve, reject) => {
    const socket = tcpConnect({ host: address, port });
    socket.once("connect", () => {
      socket.removeAllListeners("error");
      resolve(socket);
    });
    socket.once("error", reject);
  });
}

const loopbackAllowed = env.ALLOW_LOOPBACK === "1";

const platform: Platform = {
  async connect(hostname, port) {
    const addresses = await lookup(hostname, { all: true, verbatim: true }).catch((error: Error) => {
      throw new ConnectError(`DNS lookup failed: ${error.message}`);
    });
    const usable = addresses.filter(
      ({ address }) =>
        isPublicAddress(address) || (loopbackAllowed && (address === "127.0.0.1" || address === "::1")),
    );
    if (!usable.length) throw new ConnectError(`${hostname} has no public address`, "forbidden-target");
    let lastError: unknown;
    for (const { address } of usable) {
      try {
        const socket = await openSocket(address, port);
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 60_000);
        const { readable, writable } = Duplex.toWeb(socket);
        return {
          readable: readable as ReadableStream<Uint8Array>,
          writable: writable as WritableStream<Uint8Array>,
          close: async () => void socket.destroy(),
        };
      } catch (error) {
        lastError = error;
      }
    }
    throw new ConnectError(lastError instanceof Error ? lastError.message : "connect failed");
  },
  ...(Number(env.RELAY_RATE_LIMIT_PER_MINUTE ?? 60) > 0
    ? { limited: memoryLimiter(Number(env.RELAY_RATE_LIMIT_PER_MINUTE ?? 60)) }
    : {}),
  clientIp: (request) =>
    request.headers.get("fly-client-ip") ??
    (env.TRUST_PROXY === "1" ? (request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ?? null) : null) ??
    request.headers.get("x-relay-socket-ip"),
};

/** The Node request as a fetch `Request` (bodies are small: only `/v1/session` has one). */
async function toRequest(req: IncomingMessage): Promise<Request> {
  const proto = env.TRUST_PROXY === "1" || req.headers["fly-forwarded-proto"] ? "https" : "http";
  const url = `${(req.headers["x-forwarded-proto"] as string | undefined) ?? proto}://${req.headers.host ?? "localhost"}${req.url ?? "/"}`;
  const headers = new Headers();
  for (const [name, value] of Object.entries(req.headers)) {
    if (value === undefined || name === "x-relay-socket-ip") continue;
    headers.set(name, Array.isArray(value) ? value.join(", ") : value);
  }
  if (req.socket.remoteAddress) headers.set("x-relay-socket-ip", req.socket.remoteAddress);
  let body: Buffer | undefined;
  if (req.method === "POST") {
    const chunks: Buffer[] = [];
    let size = 0;
    for await (const chunk of req) {
      size += (chunk as Buffer).length;
      if (size > 16_384) throw new Error("body too large");
      chunks.push(chunk as Buffer);
    }
    body = Buffer.concat(chunks);
  }
  return new Request(url, { method: req.method, headers, body: body ? new Uint8Array(body) : null });
}

async function send(res: ServerResponse, response: Response): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((value, name) => res.setHeader(name, value));
  res.end(Buffer.from(await response.arrayBuffer()));
}

const sockets = new WebSocketServer({ noServer: true, maxPayload: 32 * 1024 * 1024 });

const server = createServer((req, res) => {
  toRequest(req)
    .then(async (request) => {
      const answer = await handleRequest(request, env, platform);
      await send(res, answer ?? new Response("WebSocket expected", { status: 426 }));
    })
    .catch(() => {
      res.statusCode = 400;
      res.end("Bad request");
    });
});

server.on("upgrade", (req, socket, head) => {
  void (async () => {
    const request = await toRequest(req);
    const answer = await handleRequest(request, env, platform);
    const refusal =
      answer ?? tunnelRefusal(env, request.headers.get("upgrade"), request.headers.get("origin"));
    if (refusal) {
      socket.end(`HTTP/1.1 ${refusal.status} ${refusal.statusText || "Refused"}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n`);
      return;
    }
    sockets.handleUpgrade(req, socket, head, (ws) => {
      ws.binaryType = "arraybuffer";
      void runTunnel(ws as never, env, platform.clientIp(request), platform);
    });
  })().catch(() => socket.destroy());
});

const port = Number(env.PORT ?? 8080);
server.listen(port, () => console.log(`haven-mail-relay ${VERSION} (node) listening on :${port}`));

for (const signal of ["SIGINT", "SIGTERM"] as const) {
  process.on(signal, () => {
    server.close();
    for (const client of sockets.clients) client.close(1001, "relay restarting");
    setTimeout(() => process.exit(0), 1000).unref();
  });
}
