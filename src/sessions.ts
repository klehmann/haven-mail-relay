/**
 * Relay sessions: a browser proves with Cloudflare Turnstile that it is not a
 * bot (`POST /v1/session` with the Turnstile token) and gets a short-lived
 * session ticket, signed by this relay (HMAC-SHA256 with `SESSION_KEY`). It
 * opens tunnels until it expires; then the browser solves Turnstile again.
 *
 * A Turnstile token is valid for one check and about five minutes, so it
 * cannot be the tunnel credential itself.
 *
 * Ticket: `base64url(JSON { v: 1, aud: "relay-session", sid, iat, exp })
 * "." base64url(HMAC-SHA256(SESSION_KEY, first part))`.
 */

export const SESSION_AUDIENCE = "relay-session";
export const DEFAULT_SESSION_MINUTES = 30;
const SITEVERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";

export interface SessionPayload {
  v: 1;
  aud: typeof SESSION_AUDIENCE;
  sid: string;
  iat: number;
  exp: number;
}

const encoder = new TextEncoder();

function base64url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(text: string): Uint8Array<ArrayBuffer> {
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

async function hmacKey(secret: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret) as Uint8Array<ArrayBuffer>,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

export async function issueSession(
  secret: string,
  minutes = DEFAULT_SESSION_MINUTES,
  now = Date.now(),
): Promise<{ session: string; expiresAt: number }> {
  const iat = Math.floor(now / 1000);
  const payload: SessionPayload = {
    v: 1,
    aud: SESSION_AUDIENCE,
    sid: base64url(crypto.getRandomValues(new Uint8Array(12))),
    iat,
    exp: iat + minutes * 60,
  };
  const body = base64url(encoder.encode(JSON.stringify(payload)));
  const mac = new Uint8Array(
    await crypto.subtle.sign("HMAC", await hmacKey(secret), encoder.encode(body) as Uint8Array<ArrayBuffer>),
  );
  return { session: `${body}.${base64url(mac)}`, expiresAt: payload.exp * 1000 };
}

/** The payload of a valid, unexpired session ticket, else null. */
export async function verifySession(session: unknown, secret: string | undefined, now = Date.now()): Promise<SessionPayload | null> {
  if (typeof session !== "string" || session.length > 1024 || !secret) return null;
  const [body, mac, extra] = session.split(".");
  if (!body || !mac || extra !== undefined) return null;
  let valid = false;
  try {
    valid = await crypto.subtle.verify(
      "HMAC",
      await hmacKey(secret),
      fromBase64url(mac),
      encoder.encode(body) as Uint8Array<ArrayBuffer>,
    );
  } catch {
    return null;
  }
  if (!valid) return null;
  try {
    const payload = JSON.parse(new TextDecoder().decode(fromBase64url(body))) as SessionPayload;
    if (payload.v !== 1 || payload.aud !== SESSION_AUDIENCE || typeof payload.exp !== "number") return null;
    return payload.exp * 1000 > now ? payload : null;
  } catch {
    return null;
  }
}

export interface TurnstileResult {
  success: boolean;
  hostname?: string;
  "error-codes"?: string[];
}

/** Cloudflare's check of a Turnstile token; one use per token. */
export async function verifyTurnstile(
  secret: string,
  token: string,
  remoteIp: string | null,
  fetcher: typeof fetch = fetch,
): Promise<TurnstileResult> {
  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (remoteIp) form.append("remoteip", remoteIp);
  const response = await fetcher(SITEVERIFY_URL, { method: "POST", body: form });
  if (!response.ok) return { success: false, "error-codes": [`http-${response.status}`] };
  return (await response.json()) as TurnstileResult;
}
