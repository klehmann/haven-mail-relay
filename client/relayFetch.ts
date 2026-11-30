/**
 * A `fetch` for CalDAV/CardDAV (and other HTTPS servers without CORS) that
 * runs HTTP/1.1 over a relay tunnel with TLS in the browser, so the relay sees
 * ciphertext only, as for IMAP and SMTP.
 *
 * Deliberately small: one request per connection (`Connection: close`),
 * Content-Length or chunked bodies, redirects followed like `fetch` does.
 * Enough for DAV; not a general HTTP client.
 */
import type { SocketProvider, TcpSocket } from "./relaySockets.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const MAX_REDIRECTS = 5;
const MAX_BODY = 50 * 1024 * 1024;

class Reader {
  private buffer = new Uint8Array(0);
  private done = false;
  constructor(private readonly socket: TcpSocket) {}

  private async fill(): Promise<boolean> {
    if (this.done) return false;
    const chunk = await this.socket.read();
    if (!chunk) {
      this.done = true;
      return false;
    }
    const next = new Uint8Array(this.buffer.length + chunk.length);
    next.set(this.buffer);
    next.set(chunk, this.buffer.length);
    this.buffer = next;
    return true;
  }

  async line(): Promise<string> {
    for (;;) {
      const index = this.buffer.indexOf(0x0a);
      if (index >= 0) {
        const line = decoder.decode(this.buffer.slice(0, index)).replace(/\r$/, "");
        this.buffer = this.buffer.slice(index + 1);
        return line;
      }
      if (this.buffer.length > 64 * 1024) throw new Error("HTTP header line too long");
      if (!(await this.fill())) throw new Error("The server closed the connection");
    }
  }

  async bytes(length: number): Promise<Uint8Array> {
    while (this.buffer.length < length) {
      if (!(await this.fill())) throw new Error("The server closed the connection mid-body");
    }
    const out = this.buffer.slice(0, length);
    this.buffer = this.buffer.slice(length);
    return out;
  }

  async rest(): Promise<Uint8Array> {
    while (await this.fill()) {
      if (this.buffer.length > MAX_BODY) throw new Error("Response too large");
    }
    const out = this.buffer;
    this.buffer = new Uint8Array(0);
    return out;
  }
}

async function readBody(reader: Reader, headers: Headers): Promise<Uint8Array> {
  if ((headers.get("transfer-encoding") ?? "").toLowerCase().includes("chunked")) {
    const parts: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const size = parseInt((await reader.line()).split(";")[0]!.trim(), 16);
      if (!Number.isFinite(size)) throw new Error("Bad chunk size");
      if (size === 0) {
        while ((await reader.line()) !== "") {
          // trailers
        }
        break;
      }
      parts.push(await reader.bytes(size));
      total += size;
      if (total > MAX_BODY) throw new Error("Response too large");
      await reader.line();
    }
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
      out.set(part, offset);
      offset += part.length;
    }
    return out;
  }
  const length = headers.get("content-length");
  if (length !== null) return reader.bytes(Number(length));
  return reader.rest();
}

async function once(sockets: SocketProvider, url: URL, method: string, headers: Headers, body: Uint8Array | null) {
  if (url.protocol !== "https:") throw new Error("Only https:// goes through the mail relay");
  const port = url.port ? Number(url.port) : 443;
  const socket = await sockets.connect({ host: url.hostname, port, tls: true });
  try {
    const lines = [`${method} ${url.pathname}${url.search} HTTP/1.1`, `Host: ${url.host}`, "Connection: close"];
    headers.forEach((value, name) => {
      if (!["host", "connection", "content-length", "transfer-encoding"].includes(name)) lines.push(`${name}: ${value}`);
    });
    if (!headers.has("user-agent")) lines.push("User-Agent: Haven");
    if (body) lines.push(`Content-Length: ${body.length}`);
    const head = encoder.encode(`${lines.join("\r\n")}\r\n\r\n`);
    await socket.write(body ? concat(head, body) : head);

    const reader = new Reader(socket);
    let status: number;
    let statusText: string;
    // Skip 1xx interim responses.
    for (;;) {
      const match = /^HTTP\/1\.[01] (\d{3}) ?(.*)$/.exec(await reader.line());
      if (!match) throw new Error("Not an HTTP response");
      status = Number(match[1]);
      statusText = match[2] ?? "";
      if (status >= 200 || status === 101) break;
      while ((await reader.line()) !== "") {
        // interim headers
      }
    }
    const responseHeaders = new Headers();
    for (let line = await reader.line(); line !== ""; line = await reader.line()) {
      const colon = line.indexOf(":");
      if (colon > 0) responseHeaders.append(line.slice(0, colon).trim(), line.slice(colon + 1).trim());
    }
    const noBody = method === "HEAD" || status === 204 || status === 304;
    const responseBody = noBody ? new Uint8Array(0) : await readBody(reader, responseHeaders);
    return { status, statusText, headers: responseHeaders, body: responseBody };
  } finally {
    await socket.close().catch(() => undefined);
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

export function relayFetch(sockets: SocketProvider): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    const request = new Request(input, init);
    let url = new URL(request.url);
    let method = request.method.toUpperCase();
    let body: Uint8Array | null = request.body ? new Uint8Array(await request.arrayBuffer()) : null;
    const headers = new Headers(request.headers);
    for (let hop = 0; ; hop++) {
      const response = await once(sockets, url, method, headers, body);
      const location = response.headers.get("location");
      if ([301, 302, 303, 307, 308].includes(response.status) && location && request.redirect !== "manual") {
        if (hop >= MAX_REDIRECTS) throw new Error("Too many redirects");
        const next = new URL(location, url);
        if (next.origin !== url.origin) headers.delete("authorization"); // never leak credentials to another host
        if (response.status === 303 || ((response.status === 301 || response.status === 302) && method === "POST")) {
          method = "GET";
          body = null;
        }
        url = next;
        continue;
      }
      const result = new Response(response.body.length ? (response.body as BodyInit) : null, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
      Object.defineProperty(result, "url", { value: url.toString() });
      return result;
    }
  };
}
