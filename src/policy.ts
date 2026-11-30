/**
 * What the relay lets a client connect to. Pure functions, so they run in
 * Node tests as well as in the Worker.
 *
 * The relay is a byte pipe: without these rules a leaked token would make it
 * an open TCP proxy. So only mail/DAV ports, only DNS names (no IP literals,
 * no single-label or local names), and optionally only listed hosts.
 */

/** IMAP (143 STARTTLS, 993 TLS), SMTP submission (465 TLS, 587 STARTTLS), HTTPS (CalDAV/CardDAV/JMAP). */
export const DEFAULT_PORTS = [143, 993, 465, 587, 443];

export interface RelayPolicy {
  ports: Set<number>;
  /** Host patterns like `imap.gmx.net` or `*.example.com`. Empty: every public DNS name. */
  hosts: string[];
  /** Browser origins allowed to open a tunnel. Empty: any origin (the token still applies). */
  origins: string[];
}

export interface PolicyEnv {
  ALLOWED_PORTS?: string;
  ALLOWED_HOSTS?: string;
  ALLOWED_ORIGINS?: string;
}

function list(value: string | undefined): string[] {
  return (value ?? "")
    .split(/[\s,]+/)
    .map((item) => item.trim().toLowerCase())
    .filter(Boolean);
}

export function readPolicy(env: PolicyEnv): RelayPolicy {
  const ports = list(env.ALLOWED_PORTS)
    .map(Number)
    .filter((port) => Number.isInteger(port) && port > 0 && port < 65536 && port !== 25);
  return {
    ports: new Set(ports.length ? ports : DEFAULT_PORTS),
    hosts: list(env.ALLOWED_HOSTS),
    origins: list(env.ALLOWED_ORIGINS).map((origin) => origin.replace(/\/+$/, "")),
  };
}

const LABEL = /^(?!-)[a-z0-9-]{1,63}(?<!-)$/;

/** A public DNS name: at least two labels, no IP literal, nothing local. */
export function isPublicHostname(host: string): boolean {
  const name = host.toLowerCase();
  if (name.length > 253 || name.includes(":")) return false;
  const labels = name.split(".");
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label))) return false;
  if (/^\d+$/.test(labels[labels.length - 1]!)) return false; // 10.0.0.1 and friends
  const tld = labels[labels.length - 1]!;
  return !["localhost", "local", "internal", "lan", "home", "intranet", "test", "invalid"].includes(tld);
}

export function hostMatches(host: string, pattern: string): boolean {
  if (pattern.startsWith("*.")) {
    const suffix = pattern.slice(1); // ".example.com"
    return host.endsWith(suffix) && host.length > suffix.length;
  }
  return host === pattern;
}

export type TargetCheck = { ok: true } | { ok: false; reason: string };

export function checkTarget(policy: RelayPolicy, host: unknown, port: unknown, allowLoopback = false): TargetCheck {
  if (typeof host !== "string" || typeof port !== "number") return { ok: false, reason: "host and port are required" };
  const name = host.trim().toLowerCase().replace(/\.$/, "");
  if (!policy.ports.has(port)) return { ok: false, reason: `port ${port} is not allowed` };
  const loopback = allowLoopback && (name === "localhost" || name === "127.0.0.1");
  if (!loopback && !isPublicHostname(name)) return { ok: false, reason: `${host} is not a public host name` };
  if (!loopback && policy.hosts.length && !policy.hosts.some((pattern) => hostMatches(name, pattern))) {
    return { ok: false, reason: `${host} is not on this relay's host list` };
  }
  return { ok: true };
}

export function originAllowed(policy: RelayPolicy, origin: string | null): boolean {
  if (!policy.origins.length) return true;
  if (!origin) return false;
  return policy.origins.includes(origin.toLowerCase());
}
