/**
 * A `fetch` for CalDAV/CardDAV, JMAP and other HTTPS servers without CORS
 * that runs HTTP/1.1 over a relay tunnel with TLS in the browser, so the
 * relay sees ciphertext only, as for IMAP and SMTP.
 *
 * - Connections are kept alive and reused per host (a TLS handshake in
 *   JavaScript plus the tunnel costs a few hundred milliseconds), at most
 *   {@link MAX_IDLE_PER_HOST} idle ones, each for {@link IDLE_MS}.
 * - Response bodies stream: `Response.body` is fed as bytes arrive, and the
 *   connection goes back to the pool once the body has been read to its end.
 * - Content-Length, chunked and read-until-close bodies; redirects are
 *   followed like `fetch` does.
 *
 * HTTP/1.1 only, one request at a time per connection; not a general client.
 */
import type { SocketProvider, TcpSocket } from "./relaySockets.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAX_REDIRECTS = 5;
const MAX_HEADER_LINE = 64 * 1024;
export const MAX_IDLE_PER_HOST = 4;
export const IDLE_MS = 30_000;

/** Bytes from a socket, kept as a list of chunks (no copying per packet). */
export class ChunkReader {
  private chunks: Uint8Array[] = [];
  /** Offset into chunks[0]. */
  private offset = 0;
  private buffered = 0;
  private ended = false;

  constructor(private readonly socket: Pick<TcpSocket, "read">) {}

  get available(): number {
    return this.buffered;
  }

  /** False once the socket is closed. */
  async fill(): Promise<boolean> {
    if (this.ended) return false;
    const chunk = await this.socket.read();
    if (!chunk) {
      this.ended = true;
      return false;
    }
    if (chunk.length) {
      this.chunks.push(chunk);
      this.buffered += chunk.length;
    }
    return true;
  }

  private indexOfNewline(): number {
    let seen = 0;
    for (let index = 0; index < this.chunks.length; index++) {
      const chunk = this.chunks[index]!;
      const start = index === 0 ? this.offset : 0;
      const at = chunk.indexOf(0x0a, start);
      if (at >= 0) return seen + at - start;
      seen += chunk.length - start;
    }
    return -1;
  }

  /** Up to `length` buffered bytes, removed from the buffer. */
  take(length: number): Uint8Array {
    const size = Math.min(length, this.buffered);
    const first = this.chunks[0];
    // Common case: the whole piece lies in the first chunk, no copy.
    if (first && first.length - this.offset >= size) {
      const piece = first.subarray(this.offset, this.offset + size);
      this.offset += size;
      this.buffered -= size;
      if (this.offset === first.length) {
        this.chunks.shift();
        this.offset = 0;
      }
      return piece;
    }
    const out = new Uint8Array(size);
    let written = 0;
    while (written < size) {
      const chunk = this.chunks[0]!;
      const part = Math.min(size - written, chunk.length - this.offset);
      out.set(chunk.subarray(this.offset, this.offset + part), written);
      written += part;
      this.offset += part;
      if (this.offset === chunk.length) {
        this.chunks.shift();
        this.offset = 0;
      }
    }
    this.buffered -= size;
    return out;
  }

  async line(): Promise<string> {
    for (;;) {
      const at = this.indexOfNewline();
      if (at >= 0) {
        const bytes = this.take(at + 1);
        return decoder.decode(bytes).replace(/\r?\n$/, "");
      }
      if (this.buffered > MAX_HEADER_LINE) throw new Error("HTTP header line too long");
      if (!(await this.fill())) throw new RelayConnectionClosed();
    }
  }

  async exactly(length: number): Promise<Uint8Array> {
    while (this.buffered < length) {
      if (!(await this.fill())) throw new Error("The server closed the connection mid-body");
    }
    return this.take(length);
  }
}

/** The server closed the connection before answering: on a reused connection, try again on a fresh one. */
class RelayConnectionClosed extends Error {
  constructor() {
    super("The server closed the connection");
  }
}

interface Connection {
  socket: TcpSocket;
  reader: ChunkReader;
  idleTimer?: ReturnType<typeof setTimeout>;
}

/** Idle keep-alive connections per `host:port`. */
export class ConnectionPool {
  private idle = new Map<string, Connection[]>();

  constructor(private readonly sockets: SocketProvider) {}

  async acquire(host: string, port: number): Promise<{ connection: Connection; reused: boolean }> {
    const list = this.idle.get(`${host}:${port}`);
    const pooled = list?.pop();
    if (pooled) {
      clearTimeout(pooled.idleTimer);
      return { connection: pooled, reused: true };
    }
    const socket = await this.sockets.connect({ host, port, tls: true });
    return { connection: { socket, reader: new ChunkReader(socket) }, reused: false };
  }

  release(host: string, port: number, connection: Connection): void {
    const key = `${host}:${port}`;
    const list = this.idle.get(key) ?? [];
    if (list.length >= MAX_IDLE_PER_HOST || connection.reader.available) {
      // Full pool, or bytes after the response (a protocol error): do not reuse.
      void connection.socket.close().catch(() => undefined);
      return;
    }
    connection.idleTimer = setTimeout(() => {
      const current = this.idle.get(key);
      const index = current?.indexOf(connection) ?? -1;
      if (current && index >= 0) current.splice(index, 1);
      void connection.socket.close().catch(() => undefined);
    }, IDLE_MS);
    list.push(connection);
    this.idle.set(key, list);
  }

  discard(connection: Connection): void {
    void connection.socket.close().catch(() => undefined);
  }

  /** Idle connections per host, for tests. */
  idleCount(host: string, port: number): number {
    return this.idle.get(`${host}:${port}`)?.length ?? 0;
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

interface Head {
  status: number;
  statusText: string;
  headers: Headers;
}

async function readHead(reader: ChunkReader): Promise<Head> {
  for (;;) {
    const match = /^HTTP\/1\.[01] (\d{3}) ?(.*)$/.exec(await reader.line());
    if (!match) throw new Error("Not an HTTP/1.1 response");
    const status = Number(match[1]);
    const headers = new Headers();
    for (let line = await reader.line(); line !== ""; line = await reader.line()) {
      const colon = line.indexOf(":");
      if (colon > 0) headers.append(line.slice(0, colon).trim(), line.slice(colon + 1).trim());
    }
    // 1xx interim responses (100 Continue) precede the real one.
    if (status >= 200 || status === 101) return { status, statusText: match[2] ?? "", headers };
  }
}

type BodyFraming =
  { kind: "none" } | { kind: "length"; length: number } | { kind: "chunked" } | { kind: "close" };

function framingOf(method: string, head: Head): BodyFraming {
  if (method === "HEAD" || head.status === 204 || head.status === 304) return { kind: "none" };
  if ((head.headers.get("transfer-encoding") ?? "").toLowerCase().includes("chunked"))
    return { kind: "chunked" };
  const length = head.headers.get("content-length");
  if (length !== null && /^\d+$/.test(length.trim())) {
    const bytes = Number(length);
    return bytes === 0 ? { kind: "none" } : { kind: "length", length: bytes };
  }
  return { kind: "close" };
}

/**
 * The body as a stream. `done(reusable)` runs once when it was read to its
 * end (or failed / was cancelled), so the connection can go back to the pool.
 */
function bodyStream(
  reader: ChunkReader,
  framing: BodyFraming,
  done: (reusable: boolean) => void,
): ReadableStream<Uint8Array> {
  let remaining = framing.kind === "length" ? framing.length : 0;
  let chunkLeft = 0;
  let finished = false;
  const finish = (reusable: boolean) => {
    if (finished) return;
    finished = true;
    done(reusable);
  };
  return new ReadableStream<Uint8Array>({
    async pull(controller) {
      try {
        if (framing.kind === "length") {
          if (remaining === 0) {
            controller.close();
            return finish(true);
          }
          if (!reader.available && !(await reader.fill()))
            throw new Error("The server closed the connection mid-body");
          const piece = reader.take(Math.min(remaining, reader.available));
          remaining -= piece.length;
          controller.enqueue(piece);
          if (remaining === 0) {
            controller.close();
            finish(true);
          }
          return;
        }
        if (framing.kind === "chunked") {
          if (chunkLeft === 0) {
            const size = parseInt((await reader.line()).split(";")[0]!.trim(), 16);
            if (!Number.isFinite(size)) throw new Error("Bad chunk size");
            if (size === 0) {
              while ((await reader.line()) !== "") {
                // trailers
              }
              controller.close();
              return finish(true);
            }
            chunkLeft = size;
          }
          if (!reader.available && !(await reader.fill()))
            throw new Error("The server closed the connection mid-body");
          const piece = reader.take(Math.min(chunkLeft, reader.available));
          chunkLeft -= piece.length;
          controller.enqueue(piece);
          if (chunkLeft === 0) await reader.line(); // CRLF after the chunk
          return;
        }
        // Until the server closes the connection.
        if (reader.available) {
          controller.enqueue(reader.take(reader.available));
          return;
        }
        if (await reader.fill()) return;
        controller.close();
        finish(false);
      } catch (error) {
        finish(false);
        controller.error(error);
      }
    },
    cancel() {
      finish(false);
    },
  });
}

async function send(
  pool: ConnectionPool,
  url: URL,
  method: string,
  headers: Headers,
  body: Uint8Array | null,
  signal: AbortSignal | null,
): Promise<{ head: Head; body: ReadableStream<Uint8Array> | null }> {
  if (url.protocol !== "https:") throw new TypeError("Only https:// goes through the mail relay");
  const host = url.hostname;
  const port = url.port ? Number(url.port) : 443;
  const lines = [
    `${method} ${url.pathname}${url.search} HTTP/1.1`,
    `Host: ${url.host}`,
    "Connection: keep-alive",
  ];
  headers.forEach((value, name) => {
    if (!["host", "connection", "content-length", "transfer-encoding", "keep-alive"].includes(name)) {
      lines.push(`${name}: ${value}`);
    }
  });
  if (!headers.has("user-agent")) lines.push("User-Agent: Haven");
  if (body || !["GET", "HEAD"].includes(method)) lines.push(`Content-Length: ${body?.length ?? 0}`);
  const head = encoder.encode(`${lines.join("\r\n")}\r\n\r\n`);
  const request = body ? concat(head, body) : head;

  for (let attempt = 0; ; attempt++) {
    signal?.throwIfAborted();
    const { connection, reused } = await pool.acquire(host, port);
    try {
      await connection.socket.write(request);
      const response = await readHead(connection.reader);
      const framing = framingOf(method, response);
      const keepAlive =
        framing.kind !== "close" && (response.headers.get("connection") ?? "").toLowerCase() !== "close";
      const done = (reusable: boolean) =>
        reusable && keepAlive ? pool.release(host, port, connection) : pool.discard(connection);
      if (framing.kind === "none") {
        done(true);
        return { head: response, body: null };
      }
      return { head: response, body: bodyStream(connection.reader, framing, done) };
    } catch (error) {
      pool.discard(connection);
      // A pooled connection the server had already closed: once more on a fresh one.
      if (reused && attempt === 0 && error instanceof RelayConnectionClosed) continue;
      throw error;
    }
  }
}

const pools = new WeakMap<SocketProvider, ConnectionPool>();

export function relayFetch(sockets: SocketProvider): typeof fetch {
  let pool = pools.get(sockets);
  if (!pool) {
    pool = new ConnectionPool(sockets);
    pools.set(sockets, pool);
  }
  const connections = pool;
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    let url = new URL(request.url);
    let method = request.method.toUpperCase();
    let body: Uint8Array | null = request.body ? new Uint8Array(await request.arrayBuffer()) : null;
    const headers = new Headers(request.headers);
    for (let hop = 0; ; hop++) {
      const answer = await send(connections, url, method, headers, body, init?.signal ?? null);
      const location = answer.head.headers.get("location");
      if (
        [301, 302, 303, 307, 308].includes(answer.head.status) &&
        location &&
        request.redirect !== "manual"
      ) {
        // Read the redirect's body away so its connection can be reused.
        await answer.body?.pipeTo(new WritableStream()).catch(() => undefined);
        if (hop >= MAX_REDIRECTS) throw new TypeError("Too many redirects");
        const next = new URL(location, url);
        if (next.origin !== url.origin) headers.delete("authorization"); // never leak credentials to another host
        if (
          answer.head.status === 303 ||
          ((answer.head.status === 301 || answer.head.status === 302) && method === "POST")
        ) {
          method = "GET";
          body = null;
        }
        url = next;
        continue;
      }
      const result = new Response(answer.body, {
        status: answer.head.status,
        statusText: answer.head.statusText,
        headers: answer.head.headers,
      });
      Object.defineProperty(result, "url", { value: url.toString() });
      return result;
    }
  };
}
