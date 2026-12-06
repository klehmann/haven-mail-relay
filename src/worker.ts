/**
 * Haven Mail Relay as a Cloudflare Worker (see `relay.ts` for the protocol).
 * TCP comes from `connect()` (`cloudflare:sockets`); Cloudflare refuses
 * targets on its own network, which Haven hears as `cloudflare-target`.
 */
import { connect } from "cloudflare:sockets";

import { ConnectError, handleRequest, runTunnel, tunnelRefusal, type Env as RelayEnv, type Platform } from "./relay.ts";

export interface Env extends RelayEnv {
  /** Optional Workers rate-limit binding, keyed per IP, session, tenant (tickets) or token. */
  RELAY_RATE_LIMIT?: { limit(options: { key: string }): Promise<{ success: boolean }> };
}

function platformFor(env: Env): Platform {
  return {
    async connect(hostname, port) {
      const socket = connect({ hostname, port }, { secureTransport: "off", allowHalfOpen: false });
      try {
        await socket.opened;
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        throw new ConnectError(
          message,
          /cannot connect to the specified address|proxy request failed/i.test(message) ? "cloudflare-target" : "unreachable",
        );
      }
      return socket;
    },
    ...(env.RELAY_RATE_LIMIT
      ? {
          async limited(key: string) {
            return !(await env.RELAY_RATE_LIMIT!.limit({ key })).success;
          },
        }
      : {}),
    clientIp: (request) => request.headers.get("cf-connecting-ip"),
  };
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const platform = platformFor(env);
    const answer = await handleRequest(request, env, platform);
    if (answer) return answer;
    const refusal = tunnelRefusal(env, request.headers.get("upgrade"), request.headers.get("origin"));
    if (refusal) return refusal;
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair) as [WebSocket, WebSocket];
    server.accept();
    (server as WebSocket & { binaryType: string }).binaryType = "arraybuffer";
    // Not waitUntil (capped at 30 s after the response): the open WebSocket keeps the request alive.
    void runTunnel(server, env, platform.clientIp(request), platform);
    return new Response(null, { status: 101, webSocket: client });
  },
} satisfies ExportedHandler<Env>;
