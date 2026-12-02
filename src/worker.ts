/**
 * Haven Mail Relay: a TCP tunnel over WebSocket for the Haven PWA.
 *
 * Browsers have no sockets, so the Haven PWA cannot speak IMAP or SMTP and
 * cannot reach CalDAV servers that send no CORS headers. This Worker opens the
 * TCP connection for it (`connect()` from `cloudflare:sockets`) and pipes the
 * bytes through a WebSocket. TLS runs in the browser, end to end with the mail
 * server: the Worker only ever sees ciphertext (and the host name).
 *
 * Protocol (`/v1/tunnel`, WebSocket):
 *   1. client → text  {"v":1,"token":"…" | "ticket":"…","host":"imap.example.com","port":993}
 *   2. relay  → text  {"ok":true} | {"ok":false,"code":"…","error":"…"} (then close);
 *      code is protocol | unauthorized | forbidden-target | unreachable |
 *      cloudflare-target (Cloudflare does not let Workers open TCP to its own IPs)
 *   3. binary frames in both directions are the TCP byte stream; the text
 *      frame "ping" (answered with "pong") keeps a quiet tunnel open.
 * The token goes in the first message, not in the URL, so it never lands in
 * access logs.
 */
import { connect } from "cloudflare:sockets";

import { checkTarget, originAllowed, readPolicy, type PolicyEnv } from "./policy.ts";
import { publicKeysOf, verifyTicket } from "./tickets.ts";

export interface Env extends PolicyEnv {
  /** Secret. One or more tokens separated by commas (for rotation). */
  RELAY_TOKEN?: string;
  /**
   * Public keys (raw Ed25519, base64, comma-separated) of MindooDB servers
   * whose relay tickets open a tunnel (src/tickets.ts). Mindoo's default
   * relay uses these instead of a shared token.
   */
  TICKET_PUBLIC_KEYS?: string;
  /** Optional Workers rate-limit binding, keyed per tenant (tickets) or per token. */
  RELAY_RATE_LIMIT?: { limit(options: { key: string }): Promise<{ success: boolean }> };
  /** Local development only: lets the tunnel reach localhost. */
  ALLOW_LOOPBACK?: string;
  /** "1": log bytes/reads/frames per tunnel (for measuring). */
  LOG_STATS?: string;
}

const VERSION = "0.3.0";

type RefusalCode =
  | "protocol"
  | "unauthorized"
  | "rate-limited"
  | "forbidden-target"
  | "unreachable"
  | "cloudflare-target";
const AUTH_TIMEOUT_MS = 10_000;
const CONNECT_TIMEOUT_MS = 15_000;
/** Upper bound for one WebSocket frame to the browser (the Worker accepts 32 MiB inbound). */
const MAX_FRAME = 1024 * 1024;

const encoder = new TextEncoder();

async function sameSecret(given: string, expected: string): Promise<boolean> {
  // Hash first so both sides have the same length for timingSafeEqual.
  const [a, b] = await Promise.all(
    [given, expected].map((value) => crypto.subtle.digest("SHA-256", encoder.encode(value))),
  );
  return crypto.subtle.timingSafeEqual(a!, b!);
}

async function tokenValid(env: Env, token: unknown): Promise<boolean> {
  if (typeof token !== "string" || token.length < 16) return false;
  const tokens = (env.RELAY_TOKEN ?? "").split(",").map((item) => item.trim()).filter((item) => item.length >= 16);
  let ok = false;
  for (const expected of tokens) ok = (await sameSecret(token, expected)) || ok;
  return ok;
}

function withTimeout<T>(promise: Promise<T>, ms: number, message: string): Promise<T> {
  let timer: ReturnType<typeof setTimeout>;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error(message)), ms);
    }),
  ]).finally(() => clearTimeout(timer));
}

function firstMessage(ws: WebSocket): Promise<string> {
  return new Promise((resolve, reject) => {
    const onMessage = (event: MessageEvent) => {
      ws.removeEventListener("message", onMessage);
      if (typeof event.data === "string") resolve(event.data);
      else reject(new Error("expected a text message"));
    };
    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", () => reject(new Error("closed")), { once: true });
  });
}

function closeQuietly(ws: WebSocket, code: number, reason: string): void {
  try {
    ws.close(code, reason.slice(0, 120));
  } catch {
    // already closed
  }
}

async function runTunnel(ws: WebSocket, env: Env): Promise<void> {
  const policy = readPolicy(env);
  let hello: { v?: unknown; token?: unknown; host?: unknown; port?: unknown };
  try {
    hello = JSON.parse(await withTimeout(firstMessage(ws), AUTH_TIMEOUT_MS, "no hello"));
  } catch {
    closeQuietly(ws, 1008, "hello expected");
    return;
  }
  const refuse = (code: RefusalCode, error: string, closeCode = 1008) => {
    ws.send(JSON.stringify({ ok: false, code, error }));
    closeQuietly(ws, closeCode, error);
  };
  if (hello.v !== 1) return refuse("protocol", "unsupported protocol version");
  // A tenant member's ticket from a MindooDB server, or the relay's own token.
  const ticket = await verifyTicket((hello as { ticket?: unknown }).ticket, publicKeysOf(env.TICKET_PUBLIC_KEYS));
  if (!ticket && !(await tokenValid(env, hello.token))) return refuse("unauthorized", "invalid ticket or token");
  if (env.RELAY_RATE_LIMIT) {
    const key = ticket ? `tenant:${ticket.tid}` : "token";
    const { success } = await env.RELAY_RATE_LIMIT.limit({ key });
    if (!success) return refuse("rate-limited", "too many tunnels, try again shortly", 1013);
  }
  const target = checkTarget(policy, hello.host, hello.port, env.ALLOW_LOOPBACK === "1");
  if (!target.ok) return refuse("forbidden-target", target.reason);
  const hostname = (hello.host as string).trim().toLowerCase();
  const port = hello.port as number;

  let socket: Socket;
  try {
    socket = connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: false });
    await withTimeout(socket.opened, CONNECT_TIMEOUT_MS, "connect timed out");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const code = /cannot connect to the specified address|proxy request failed/i.test(message)
      ? "cloudflare-target"
      : "unreachable";
    return refuse(code, `cannot reach ${hostname}:${port}: ${message}`, 1011);
  }
  ws.send(JSON.stringify({ ok: true }));

  const writer = socket.writable.getWriter();
  let open = true;
  const shutdown = (code: number, reason: string) => {
    if (!open) return;
    open = false;
    closeQuietly(ws, code, reason);
    socket.close().catch(() => undefined);
  };

  // Browser → server. Writes are chained so they stay in order.
  let writes = Promise.resolve();
  ws.addEventListener("message", (event: MessageEvent) => {
    // Text frames after the hello are keepalives: Cloudflare ends WebSockets
    // that stay silent for about a minute, e.g. during IMAP IDLE.
    if (typeof event.data === "string") {
      if (event.data === "ping") ws.send("pong");
      return;
    }
    // Newer compatibility dates deliver binary frames as Blob unless binaryType is set.
    const data = event.data as ArrayBuffer | Blob;
    writes = writes
      .then(async () => writer.write(new Uint8Array(data instanceof Blob ? await data.arrayBuffer() : data)))
      .catch(() => shutdown(1011, "write failed"));
  });
  ws.addEventListener("close", () => shutdown(1000, "client closed"));
  ws.addEventListener("error", () => shutdown(1011, "websocket error"));

  // Server → browser. Chunks that are already there go out as one frame:
  // every frame costs CPU time, which is what the Workers plans meter.
  try {
    const reader = socket.readable.getReader();
    const NOT_YET = null;
    let next = reader.read();
    let reads = 0;
    let frames = 0;
    let bytes = 0;
    for (;;) {
      const first = await next;
      if (first.done || !open) break;
      const parts = [first.value];
      let size = first.value.byteLength;
      let ended = false;
      next = reader.read();
      reads++;
      while (size < MAX_FRAME) {
        const ready = await Promise.race([next, NOT_YET]);
        if (ready === NOT_YET) break;
        if (ready.done) {
          ended = true;
          break;
        }
        parts.push(ready.value);
        size += ready.value.byteLength;
        next = reader.read();
        reads++;
      }
      let frame = parts[0]!;
      if (parts.length > 1) {
        frame = new Uint8Array(size);
        let offset = 0;
        for (const part of parts) {
          frame.set(part, offset);
          offset += part.byteLength;
        }
      }
      ws.send(frame);
      frames++;
      bytes += size;
      if (ended) break;
    }
    if (env.LOG_STATS === "1") console.log(JSON.stringify({ reads, frames, bytes }));
    shutdown(1000, "server closed");
  } catch (error) {
    shutdown(1011, error instanceof Error ? error.message : "read failed");
  }
}

function statusPage(env: Env): Response {
  const policy = readPolicy(env);
  const tickets = publicKeysOf(env.TICKET_PUBLIC_KEYS).length > 0;
  const configured = Boolean(env.RELAY_TOKEN && env.RELAY_TOKEN.length >= 16) || tickets;
  const body = {
    service: "haven-mail-relay",
    version: VERSION,
    ready: configured,
    hint: configured ? undefined : "Set the RELAY_TOKEN secret (at least 16 characters) or TICKET_PUBLIC_KEYS.",
    auth: [
      ...(env.RELAY_TOKEN ? ["token"] : []),
      ...(tickets ? ["ticket"] : []),
    ],
    ports: [...policy.ports],
    hosts: policy.hosts.length ? policy.hosts : "any public host",
    origins: policy.origins.length ? policy.origins : "any",
  };
  return new Response(JSON.stringify(body, null, 2), {
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/v1/status") return statusPage(env);
    if (url.pathname !== "/v1/tunnel") return new Response("Not found", { status: 404 });
    if (request.headers.get("upgrade")?.toLowerCase() !== "websocket") {
      return new Response("WebSocket expected", { status: 426 });
    }
    if (!originAllowed(readPolicy(env), request.headers.get("origin"))) {
      return new Response("Origin not allowed", { status: 403 });
    }
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    server.accept();
    (server as WebSocket & { binaryType: string }).binaryType = "arraybuffer";
    // Not waitUntil (capped at 30 s after the response): the open WebSocket keeps the request alive.
    void runTunnel(server, env);
    return new Response(null, { status: 101, webSocket: client });
  },
} satisfies ExportedHandler<Env>;
