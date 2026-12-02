/**
 * Relay tickets from a MindooDB server (MindooDB `src/server/relayTickets.ts`):
 * `base64url(JSON payload) "." base64url(Ed25519 signature)`, payload
 * `{ v: 1, aud: "mindoo-mail-relay", tid, sub, iat, exp }`. The relay holds
 * only the server's public key(s) (`TICKET_PUBLIC_KEYS`), so a ticket proves
 * the caller is a member of a tenant on that server without a database.
 */

export const TICKET_AUDIENCE = "mindoo-mail-relay";

export interface TicketPayload {
  v: 1;
  aud: string;
  tid: string;
  sub: string;
  iat: number;
  exp: number;
}

const encoder = new TextEncoder();

function fromBase64(text: string): Uint8Array<ArrayBuffer> {
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const binary = atob(normalized + "=".repeat((4 - (normalized.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

export function publicKeysOf(value: string | undefined): string[] {
  return (value ?? "")
    .split(/[\s,]+/)
    .map((key) => key.trim())
    .filter(Boolean);
}

/** The payload of a valid ticket, else null (bad signature, audience, or expired). */
export async function verifyTicket(ticket: unknown, publicKeys: string[], now = Date.now()): Promise<TicketPayload | null> {
  if (typeof ticket !== "string" || ticket.length > 4096 || !publicKeys.length) return null;
  const [body, signature, extra] = ticket.split(".");
  if (!body || !signature || extra !== undefined) return null;
  let payload: TicketPayload;
  try {
    payload = JSON.parse(new TextDecoder().decode(fromBase64(body))) as TicketPayload;
  } catch {
    return null;
  }
  const seconds = Math.floor(now / 1000);
  if (payload.v !== 1 || payload.aud !== TICKET_AUDIENCE || typeof payload.tid !== "string") return null;
  if (typeof payload.exp !== "number" || payload.exp < seconds || payload.iat > seconds + 60) return null;
  for (const publicKey of publicKeys) {
    try {
      const key = await crypto.subtle.importKey("raw", fromBase64(publicKey), { name: "Ed25519" }, false, ["verify"]);
      const valid = await crypto.subtle.verify(
        { name: "Ed25519" },
        key,
        fromBase64(signature),
        encoder.encode(body) as Uint8Array<ArrayBuffer>,
      );
      if (valid) return payload;
    } catch {
      // not a usable key; try the next
    }
  }
  return null;
}
