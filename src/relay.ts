/**
 * Haven Mail Relay: a TCP tunnel over WebSocket for the Haven PWA. This is the
 * platform-neutral part; `worker.ts` runs it as a Cloudflare Worker and
 * `node/server.ts` as a Node server (Fly.io, Docker, any VM).
 *
 * Browsers have no sockets, so the Haven PWA cannot speak IMAP or SMTP and
 * cannot reach CalDAV servers that send no CORS headers. The relay opens the
 * TCP connection for it and pipes the bytes through a WebSocket. TLS runs in
 * the browser, end to end with the mail server: the relay only ever sees
 * ciphertext (and the host name).
 *
 * Protocol (`/v1/tunnel`, WebSocket):
 *   0. optional: POST /v1/session {"turnstile":"…"} → {"session":"…","expiresAt":…}
 *   1. client → text  {"v":1,"session" | "ticket" | "token":"…","host":"imap.example.com","port":993}
 *   2. relay  → text  {"ok":true} | {"ok":false,"code":"…","error":"…"} (then close);
 *      code is protocol | unauthorized | forbidden-target | unreachable |
 *      cloudflare-target (Cloudflare does not let Workers open TCP to its own IPs;
 *      a relay outside Cloudflare can reach those hosts)
 *   3. binary frames in both directions are the TCP byte stream; the text
 *      frame "ping" (answered with "pong") keeps a quiet tunnel open.
 * The token goes in the first message, not in the URL, so it never lands in
 * access logs.
 */
import { checkTarget, originAllowed, readPolicy, type PolicyEnv } from "./policy.ts";
import { turnstilePage } from "./turnstilePage.ts";
import { DEFAULT_SESSION_MINUTES, issueSession, verifySession, verifyTurnstile } from "./sessions.ts";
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
  /**
   * Secret of the Cloudflare Turnstile widget. With it (and SESSION_KEY),
   * `POST /v1/session` trades a solved Turnstile challenge for a session
   * ticket that opens tunnels (src/sessions.ts).
   */
  TURNSTILE_SECRET?: string;
  /** Site key of the Turnstile widget, for the check page `/v1/turnstile`. */
  TURNSTILE_SITE_KEY?: string;
  /** Secret for signing session tickets (any long random string). */
  SESSION_KEY?: string;
  /** Session lifetime in minutes (default 30). */
  SESSION_MINUTES?: string;
  /** Local development only: lets the tunnel reach localhost. */
  ALLOW_LOOPBACK?: string;
  /** "1": log bytes/reads/frames per tunnel (for measuring). */
  LOG_STATS?: string;
}

export const VERSION = "0.5.0";

/** A TCP connection to the target, as Cloudflare's `connect()` returns it. */
export interface Upstream {
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
  close(): Promise<void>;
}

/** What the relay needs from where it runs. */
export interface Platform {
  /** Opens TCP (no TLS) to a target that passed the policy; rejects with a {@link ConnectError}. */
  connect(hostname: string, port: number): Promise<Upstream>;
  /** True when `key` went over its rate limit; absent: no limit. */
  limited?(key: string): Promise<boolean>;
  /** The client's IP address from the request, if the platform knows it. */
  clientIp(request: Request): string | null;
}

/** A failed connect, with the code Haven gets. */
export class ConnectError extends Error {
  constructor(
    message: string,
    readonly code: "unreachable" | "cloudflare-target" | "forbidden-target" = "unreachable",
  ) {
    super(message);
  }
}

/** The WebSocket API both platforms offer (Workers' server socket, the `ws` package). */
export interface TunnelSocket {
  send(data: string | Uint8Array): void;
  close(code?: number, reason?: string): void;
  addEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
  addEventListener(type: "close" | "error", listener: () => void, options?: { once?: boolean }): void;
  removeEventListener(type: "message", listener: (event: { data: unknown }) => void): void;
}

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
  // Hash first so both sides have the same length, then compare every byte.
  const [a, b] = await Promise.all(
    [given, expected].map(async (value) => new Uint8Array(await crypto.subtle.digest("SHA-256", encoder.encode(value)))),
  );
  let difference = 0;
  for (let i = 0; i < a!.length; i++) difference |= a![i]! ^ b![i]!;
  return difference === 0;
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

function firstMessage(ws: TunnelSocket): Promise<string> {
  return new Promise((resolve, reject) => {
    const onMessage = (event: { data: unknown }) => {
      ws.removeEventListener("message", onMessage);
      if (typeof event.data === "string") resolve(event.data);
      else reject(new Error("expected a text message"));
    };
    ws.addEventListener("message", onMessage);
    ws.addEventListener("close", () => reject(new Error("closed")), { once: true });
  });
}

function closeQuietly(ws: TunnelSocket, code: number, reason: string): void {
  try {
    ws.close(code, reason.slice(0, 120));
  } catch {
    // already closed
  }
}

async function limited(platform: Platform, key: string): Promise<boolean> {
  return (await platform.limited?.(key)) ?? false;
}

function corsHeaders(env: Env, origin: string | null): Record<string, string> {
  const policy = readPolicy(env);
  const allowed = origin && originAllowed(policy, origin) ? origin : policy.origins.length ? "" : "*";
  return allowed
    ? {
        "access-control-allow-origin": allowed,
        "access-control-allow-methods": "POST, OPTIONS",
        "access-control-allow-headers": "content-type",
        vary: "origin",
      }
    : {};
}

/** `POST /v1/session` {"turnstile": "<token>"} → {"session","expiresAt"}. */
async function createSession(request: Request, env: Env, platform: Platform): Promise<Response> {
  const origin = request.headers.get("origin");
  const headers = { "content-type": "application/json", ...corsHeaders(env, origin) };
  const answer = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers });
  if (!env.TURNSTILE_SECRET || !env.SESSION_KEY) return answer(503, { error: "sessions are not enabled" });
  // The relay's own check page (/v1/turnstile) asks same-origin.
  const sameOrigin = origin === new URL(request.url).origin;
  if (!sameOrigin && !originAllowed(readPolicy(env), origin)) return answer(403, { error: "origin not allowed" });
  const ip = platform.clientIp(request);
  if (await limited(platform, `session-ip:${ip ?? "unknown"}`)) return answer(429, { error: "too many sessions" });
  let token: unknown;
  try {
    token = ((await request.json()) as { turnstile?: unknown }).turnstile;
  } catch {
    return answer(400, { error: "JSON body expected" });
  }
  if (typeof token !== "string" || !token || token.length > 2048) return answer(400, { error: "turnstile token expected" });
  const check = await verifyTurnstile(env.TURNSTILE_SECRET, token, ip);
  if (!check.success) return answer(401, { error: "turnstile check failed", codes: check["error-codes"] ?? [] });
  const minutes = Math.min(Math.max(Number(env.SESSION_MINUTES) || DEFAULT_SESSION_MINUTES, 1), 24 * 60);
  return answer(200, await issueSession(env.SESSION_KEY, minutes));
}

/** Serves one tunnel on an accepted WebSocket (binary frames as ArrayBuffer, Uint8Array or Blob). */
export async function runTunnel(ws: TunnelSocket, env: Env, ip: string | null, platform: Platform): Promise<void> {
  const policy = readPolicy(env);
  let hello: { v?: unknown; token?: unknown; ticket?: unknown; session?: unknown; host?: unknown; port?: unknown };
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
  // A Turnstile session, a tenant member's ticket from a MindooDB server, or the relay's own token.
  const session = await verifySession(hello.session, env.SESSION_KEY);
  const ticket = session ? null : await verifyTicket(hello.ticket, publicKeysOf(env.TICKET_PUBLIC_KEYS));
  if (!session && !ticket && !(await tokenValid(env, hello.token))) {
    return refuse("unauthorized", "invalid session, ticket or token");
  }
  const key = session ? `session:${session.sid}` : ticket ? `tenant:${ticket.tid}` : "token";
  if ((await limited(platform, key)) || (session && (await limited(platform, `tunnel-ip:${ip ?? "unknown"}`)))) {
    return refuse("rate-limited", "too many tunnels, try again shortly", 1013);
  }
  const target = checkTarget(policy, hello.host, hello.port, env.ALLOW_LOOPBACK === "1");
  if (!target.ok) return refuse("forbidden-target", target.reason);
  const hostname = (hello.host as string).trim().toLowerCase();
  const port = hello.port as number;

  let socket: Upstream;
  try {
    socket = await withTimeout(platform.connect(hostname, port), CONNECT_TIMEOUT_MS, "connect timed out");
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    const code = error instanceof ConnectError ? error.code : "unreachable";
    return refuse(code, `cannot reach ${hostname}:${port}: ${message}`, code === "forbidden-target" ? 1008 : 1011);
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
  ws.addEventListener("message", (event: { data: unknown }) => {
    // Text frames after the hello are keepalives: Cloudflare ends WebSockets
    // that stay silent for about a minute, e.g. during IMAP IDLE.
    if (typeof event.data === "string") {
      if (event.data === "ping") ws.send("pong");
      return;
    }
    // Workers deliver ArrayBuffer (or Blob without binaryType), the `ws` package a Buffer.
    const data = event.data as ArrayBuffer | ArrayBufferView | Blob;
    writes = writes
      .then(async () =>
        writer.write(
          data instanceof Blob
            ? new Uint8Array(await data.arrayBuffer())
            : ArrayBuffer.isView(data)
              ? new Uint8Array(data.buffer, data.byteOffset, data.byteLength)
              : new Uint8Array(data),
        ),
      )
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

function statusPage(env: Env, platform: Platform): Response {
  const policy = readPolicy(env);
  const tickets = publicKeysOf(env.TICKET_PUBLIC_KEYS).length > 0;
  const sessions = Boolean(env.TURNSTILE_SECRET && env.SESSION_KEY);
  const configured = Boolean(env.RELAY_TOKEN && env.RELAY_TOKEN.length >= 16) || tickets || sessions;
  const body = {
    service: "haven-mail-relay",
    version: VERSION,
    ready: configured,
    hint: configured ? undefined : "Set the RELAY_TOKEN secret (at least 16 characters) or TICKET_PUBLIC_KEYS.",
    rateLimit: Boolean(platform.limited),
    auth: [
      ...(env.RELAY_TOKEN ? ["token"] : []),
      ...(tickets ? ["ticket"] : []),
      ...(sessions ? ["turnstile"] : []),
    ],
    ports: [...policy.ports],
    hosts: policy.hosts.length ? policy.hosts : "any public host",
    origins: policy.origins.length ? policy.origins : "any",
  };
  return new Response(JSON.stringify(body, null, 2), {
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });
}

/**
 * Answers the plain HTTP routes: status, the Turnstile check page and
 * sessions. Returns null for `/v1/tunnel`, which the platform upgrades to a
 * WebSocket after {@link tunnelRefusal} let it through.
 */
export async function handleRequest(request: Request, env: Env, platform: Platform): Promise<Response | null> {
  const url = new URL(request.url);
  if (url.pathname === "/" || url.pathname === "/v1/status") return statusPage(env, platform);
  if (url.pathname === "/v1/turnstile" && request.method === "GET") {
    const parentOrigin = url.searchParams.get("origin") ?? "";
    if (!env.TURNSTILE_SITE_KEY || !env.TURNSTILE_SECRET || !env.SESSION_KEY) {
      return new Response("Sessions are not enabled", { status: 503 });
    }
    if (!/^https?:\/\/[^/\s]+$/.test(parentOrigin) || !originAllowed(readPolicy(env), parentOrigin)) {
      return new Response("Origin not allowed", { status: 403 });
    }
    return turnstilePage(env.TURNSTILE_SITE_KEY, parentOrigin);
  }
  if (url.pathname === "/v1/session") {
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders(env, request.headers.get("origin")) });
    }
    if (request.method === "POST") return createSession(request, env, platform);
    return new Response("Method not allowed", { status: 405 });
  }
  if (url.pathname !== "/v1/tunnel") return new Response("Not found", { status: 404 });
  return null;
}

/** Why a `/v1/tunnel` request may not become a WebSocket, or null when it may. */
export function tunnelRefusal(env: Env, upgrade: string | null, origin: string | null): Response | null {
  if (upgrade?.toLowerCase() !== "websocket") return new Response("WebSocket expected", { status: 426 });
  if (!originAllowed(readPolicy(env), origin)) return new Response("Origin not allowed", { status: 403 });
  return null;
}
