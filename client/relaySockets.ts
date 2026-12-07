/**
 * `SocketProvider` (the interface mindoomail-facade takes for IMAP and SMTP)
 * over a Haven Mail Relay tunnel, for the Haven PWA.
 *
 * TLS runs here, in the browser (`@reclaimprotocol/tls` on WebCrypto), so the
 * relay forwards ciphertext only. STARTTLS works the same way: the first bytes
 * go through in plain text, then the TLS handshake starts on the same tunnel.
 */
import { loadX509FromPem, makeTLSClient, setCryptoImplementation } from "@reclaimprotocol/tls";
import { webcryptoCrypto } from "@reclaimprotocol/tls/webcrypto";

import { checkChainConstraints } from "./strictCertificates.ts";

/** Same shapes as mindoomail-facade's net/socket.ts. */
export interface TcpSocket {
  read(): Promise<Uint8Array | null>;
  write(data: Uint8Array): Promise<void>;
  startTls(): Promise<void>;
  close(): Promise<void>;
}
export interface SocketConnectOptions {
  host: string;
  port: number;
  tls: boolean;
}
export interface SocketProvider {
  connect(options: SocketConnectOptions): Promise<TcpSocket>;
}

export interface RelayOptions {
  /** wss://haven-mail-relay.<account>.workers.dev/v1/tunnel */
  url: string;
  /** The relay's own shared token (a relay the tenant admin set up). */
  token?: string;
  /** Or: a relay ticket from the tenant's MindooDB server, asked for per connection. */
  ticket?: () => Promise<string>;
  /** Or: a session from the relay's `POST /v1/session` (after a Turnstile check), asked for per connection. */
  session?: () => Promise<string>;
  /** Extra trust anchors (PEM), for test servers with their own certificate. */
  extraRootCertificates?: string[];
  /** Defaults to the global WebSocket. */
  WebSocket?: typeof WebSocket;
  connectTimeoutMs?: number;
}

setCryptoImplementation(webcryptoCrypto);

/** Why the relay refused a tunnel (`code` from the Worker), or "relay-unreachable" when it did not answer. */
export class MailRelayError extends Error {
  constructor(
    readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "MailRelayError";
  }
}

const KEEPALIVE_MS = 30_000;

const noop = () => undefined;
const silentLogger = { trace: noop, debug: noop, info: noop, warn: noop, error: noop };

/** A byte queue with one pending reader at a time. */
class ByteQueue {
  private chunks: Uint8Array[] = [];
  private waiting: ((chunk: Uint8Array | null) => void) | null = null;
  private ended = false;
  error: Error | null = null;

  push(chunk: Uint8Array): void {
    if (this.ended || !chunk.length) return;
    if (this.waiting) {
      const resolve = this.waiting;
      this.waiting = null;
      resolve(chunk);
    } else this.chunks.push(chunk);
  }

  end(error?: Error): void {
    if (this.ended) return;
    this.ended = true;
    if (error) this.error = error;
    if (this.waiting) {
      const resolve = this.waiting;
      this.waiting = null;
      resolve(null);
    }
  }

  read(): Promise<Uint8Array | null> {
    const next = this.chunks.shift();
    if (next) return Promise.resolve(next);
    if (this.ended) return this.error ? Promise.reject(this.error) : Promise.resolve(null);
    return new Promise((resolve) => (this.waiting = resolve));
  }

  /** Everything queued so far (used when switching to TLS). */
  drain(): Uint8Array[] {
    const chunks = this.chunks;
    this.chunks = [];
    return chunks;
  }
}

function concat(a: Uint8Array, b: Uint8Array): Uint8Array {
  const out = new Uint8Array(a.length + b.length);
  out.set(a);
  out.set(b, a.length);
  return out;
}

/**
 * The tunnel credential. A session can take a while (Turnstile, maybe a click
 * by the user), so it is fetched before the WebSocket opens: the relay closes
 * a tunnel that sends no hello within 10 seconds.
 */
async function tunnelCredential(options: RelayOptions): Promise<Record<string, string | undefined>> {
  try {
    if (options.session) return { session: await options.session() };
    if (options.ticket) return { ticket: await options.ticket() };
  } catch (error) {
    throw new MailRelayError(
      "unauthorized",
      `No relay credential: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  return { token: options.token };
}

async function openTunnel(options: RelayOptions, host: string, port: number): Promise<WebSocket> {
  const auth = await tunnelCredential(options);
  const WS = options.WebSocket ?? globalThis.WebSocket;
  const ws = new WS(options.url);
  ws.binaryType = "arraybuffer";
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      ws.close();
      reject(new MailRelayError("relay-unreachable", "The mail relay did not answer in time"));
    }, options.connectTimeoutMs ?? 20_000);
    const fail = (message: string, code = "relay-unreachable") => {
      clearTimeout(timer);
      reject(new MailRelayError(code, message));
    };
    ws.onopen = () => ws.send(JSON.stringify({ v: 1, ...auth, host, port }));
    ws.onerror = () => fail("Cannot reach the mail relay");
    ws.onclose = (event) => fail(`The mail relay closed the connection (${event.code} ${event.reason})`);
    ws.onmessage = (event) => {
      clearTimeout(timer);
      if (typeof event.data !== "string") return fail("The mail relay answered with data before accepting");
      const answer = JSON.parse(event.data) as { ok: boolean; code?: string; error?: string };
      if (answer.ok) resolve();
      else fail(`The mail relay refused ${host}:${port}: ${answer.error}`, answer.code ?? "refused");
    };
  });
  return ws;
}

export function relaySockets(options: RelayOptions): SocketProvider {
  const rootCAs = options.extraRootCertificates?.map((pem) => loadX509FromPem(pem));

  return {
    async connect({ host, port, tls }): Promise<TcpSocket> {
      const ws = await openTunnel(options, host, port);
      const raw = new ByteQueue(); // bytes from the server as they arrive
      const plain = new ByteQueue(); // decrypted bytes once TLS is up
      let tlsClient: ReturnType<typeof makeTLSClient> | null = null;
      let tlsInput = Promise.resolve();

      // Cloudflare ends WebSockets that stay silent for about a minute.
      const keepalive = setInterval(() => {
        if (ws.readyState === WebSocket.OPEN) ws.send("ping");
      }, KEEPALIVE_MS);
      ws.onmessage = (event) => {
        if (typeof event.data === "string") return; // "pong"
        const bytes = new Uint8Array(event.data as ArrayBuffer);
        if (tlsClient) {
          const client = tlsClient;
          tlsInput = tlsInput.then(() => client.handleReceivedBytes(bytes)).catch((error) => {
            plain.end(error);
            ws.close();
          });
        } else raw.push(bytes);
      };
      ws.onclose = () => {
        clearInterval(keepalive);
        raw.end();
        // Let decryption of what already arrived finish first.
        void tlsInput.then(() => plain.end());
      };
      ws.onerror = () => raw.end(new Error("The mail relay connection failed"));

      async function startTls(): Promise<void> {
        if (tlsClient) throw new Error("TLS is already active");
        let chain: Uint8Array[] = [];
        await new Promise<void>((resolve, reject) => {
          const client = makeTLSClient({
            host,
            logger: silentLogger,
            verifyServerCertificate: true,
            rootCAs,
            // TLS 1.2 + 1.3, AEAD suites only.
            cipherSuites: [
              "TLS_AES_128_GCM_SHA256",
              "TLS_AES_256_GCM_SHA384",
              "TLS_CHACHA20_POLY1305_SHA256",
              "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
              "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
              "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
              "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
              "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
              "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            ],
            write({ header, content }) {
              ws.send(concat(header, content));
            },
            onRecvCertificates({ certificates }) {
              chain = certificates.map((cert) => new Uint8Array(cert.internal.rawData as ArrayBuffer));
            },
            onHandshake() {
              try {
                checkChainConstraints(chain);
                resolve();
              } catch (error) {
                reject(error);
              }
            },
            onApplicationData(data) {
              plain.push(data);
            },
            onTlsEnd(error) {
              if (error) reject(error);
              plain.end(error);
            },
          });
          tlsClient = client;
          // Bytes that came in before the switch belong to the handshake.
          for (const chunk of raw.drain()) tlsInput = tlsInput.then(() => client.handleReceivedBytes(chunk));
          client.startHandshake().catch(reject);
        }).catch((error) => {
          ws.close();
          throw error instanceof Error ? error : new Error(String(error));
        });
      }

      if (tls) await startTls();

      return {
        read: () => (tlsClient ? plain.read() : raw.read()),
        async write(data) {
          if (ws.readyState !== WebSocket.OPEN) throw new Error("The connection is closed");
          if (tlsClient) await tlsClient.write(data);
          else ws.send(data);
        },
        startTls,
        async close() {
          ws.close();
        },
      };
    },
  };
}
