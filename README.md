# Haven Mail Relay

A relay that lets the **Haven PWA** reach IMAP, SMTP (submission), CalDAV/CardDAV and Domino REST servers. Browsers have no TCP sockets, and many servers send no CORS headers or refuse browser origins. Haven Desktop and the native apps solve that in their shell; the PWA uses this relay.

**Security:** see [SECURITY.md](SECURITY.md) for why the relay and its host never see mail credentials or content.

The relay is a byte pipe: it opens the TCP connection and forwards bytes over a WebSocket. **TLS runs in the browser**, end to end with the mail server, so the relay never sees passwords or mail, only host names, timing and sizes.

The same code runs in two ways:

| | Cloudflare Worker | Node server (Fly.io, Docker, any VM) |
| --- | --- | --- |
| Entry | [`src/worker.ts`](src/worker.ts) | [`src/node/server.ts`](src/node/server.ts) |
| Setup | One click or from Haven (OAuth), free plan is enough | `fly deploy` (or `docker run`), a few dollars a month |
| Servers behind Cloudflare | **Not reachable** (Workers may not open TCP into Cloudflare's own network; Haven shows `cloudflare-target`) | Reachable |
| Rate limit | Workers rate-limit binding `RELAY_RATE_LIMIT` | In memory per process (`RELAY_RATE_LIMIT_PER_MINUTE`) |
| Private networks | Blocked by Cloudflare | Blocked by the relay: every resolved address must be public |

Protocol, sessions, Turnstile page and policy are shared ([`src/relay.ts`](src/relay.ts)), so Haven talks to both the same way. With the same `SESSION_KEY`, one Turnstile session opens tunnels on both.

## Deploy on Cloudflare

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/klehmann/haven-mail-relay)

Tenant admins usually do this from Haven instead (Settings › Tenants › Mail relay): Haven deploys the Worker into their Cloudflare account and stores URL and token in the tenant. By hand:

```bash
npm install
npx wrangler deploy
openssl rand -base64 32 | npx wrangler secret put RELAY_TOKEN
```

Then enter the Worker URL and the token in Haven (Settings › Tenants › Mail relay › manually).

## Deploy on Fly.io

Needs the [`fly` CLI](https://fly.io/docs/flyctl/install/) and a Fly.io account (pay as you go; one `shared-cpu-1x` machine with 256 MB runs the relay).

```bash
fly launch --copy-config --no-deploy --name <your-relay-name>   # creates the app from fly.toml
fly secrets set RELAY_TOKEN="$(openssl rand -base64 32)"
fly deploy
curl https://<your-relay-name>.fly.dev/v1/status
```

Before deploying, set `ALLOWED_ORIGINS` in [`fly.toml`](fly.toml) to your Haven's origin, and `primary_region` to a region near your users. Then enter `https://<your-relay-name>.fly.dev` and the token in Haven, like a Cloudflare relay.

For a custom domain: `fly certs add relay.example.com` and a CNAME to `<your-relay-name>.fly.dev`.

**Turnstile sessions** (as on Mindoo's default relay) instead of or next to the token:

```bash
fly secrets set TURNSTILE_SECRET=… SESSION_KEY=…   # SESSION_KEY: openssl rand -base64 32
```

Set `TURNSTILE_SITE_KEY` in `fly.toml`, and add the relay's hostname to the Turnstile widget's hostnames. To share sessions with a Cloudflare relay, use the same `SESSION_KEY` on both.

**Docker** without Fly: `docker build -t haven-mail-relay .` and `docker run -p 8080:8080 -e RELAY_TOKEN=… haven-mail-relay`, behind a reverse proxy with TLS (WebSockets must pass through). Behind a proxy, set `TRUST_PROXY=1` so the rate limit sees client IPs from `X-Forwarded-For`.

The Node server keeps tunnels open as long as both sides do; it closes them on deploys and restarts (Haven reconnects).

## Configuration

| Name | Kind | Meaning |
| --- | --- | --- |
| `RELAY_TOKEN` | secret | Shared secret Haven sends to open a tunnel (`openssl rand -base64 32`). Comma-separate several for rotation. |
| `TICKET_PUBLIC_KEYS` | var | Alternatively (Mindoo's default relay): Ed25519 public keys (raw, base64, comma-separated) of MindooDB servers. A tunnel then needs a 5-minute relay ticket the server issues to tenant members (`POST /:tenantId/relay-tickets`, MindooDB `MINDOODB_RELAY_TICKET_KEY`). |
| `TURNSTILE_SECRET` + `SESSION_KEY` | secrets | Mindoo's default relay: `POST /v1/session` with a solved [Cloudflare Turnstile](https://developers.cloudflare.com/turnstile/) token returns a session (HMAC-signed with `SESSION_KEY`, `SESSION_MINUTES` default 30) that opens tunnels. Keeps bots out without any account. |
| `TURNSTILE_SITE_KEY` | var | The widget's site key. With it, `GET /v1/turnstile?origin=<Haven origin>` serves the check page that Haven frames: it runs Turnstile on the relay's own origin (Haven's script policy stays closed) and posts the session to the Haven window. The widget's hostname list needs the relay's hostname. |
| `RELAY_RATE_LIMIT` | rate-limit binding (Worker) | Optional; limits sessions per IP, tunnels per session and IP, per tenant (tickets) or for the token. |
| `RELAY_RATE_LIMIT_PER_MINUTE` | var (Node) | The same limits in memory, per key and minute. Default 60, `0` turns them off. |
| `PORT` | var (Node) | Listening port, default 8080. |
| `TRUST_PROXY` | var (Node) | `1`: take the client IP from `X-Forwarded-For` (behind your own proxy). On Fly.io, `Fly-Client-IP` is used anyway. |
| `ALLOWED_HOSTS` | var | Optional host patterns, e.g. `imap.gmx.net, *.example.com`. Empty: every public DNS name. |
| `ALLOWED_PORTS` | var | Optional. Default `143, 993, 465, 587, 443`. Port 25 is never allowed. |
| `ALLOWED_ORIGINS` | var | Optional. Your Haven's origin, e.g. `https://haven.example.com`. |

On the Worker these are `vars` in `wrangler.jsonc` and secrets (`wrangler secret put`); on Fly.io `[env]` in `fly.toml` and `fly secrets set`; with Docker environment variables.

IP literals and local names (`localhost`, `*.local`, `*.internal`, …) are always refused. The Node server also refuses names that resolve only to private, loopback, link-local or other non-public addresses.

## Protocol

`GET /v1/status` → JSON with version and effective policy.

`POST /v1/session` with `{"turnstile":"…"}` → `{"session":"…","expiresAt":…}`.

`GET /v1/turnstile?origin=…` → the check page for a frame of an allowed origin; it posts `{"type":"haven-relay-session","session","expiresAt"}` (or `error`, or `interactive: true` when Turnstile wants a click) to that origin.

`/v1/tunnel` (WebSocket): first message (text) `{"v":1,"token":"…","host":"imap.example.com","port":993}` (or `"session":"…"` or `"ticket":"…"` instead of `"token"`); answer `{"ok":true}` or `{"ok":false,"code":"…","error":"…"}`; then binary frames are the TCP stream. Codes: `protocol`, `unauthorized`, `rate-limited`, `forbidden-target`, `unreachable`, `cloudflare-target` (Worker only).

## Client

- `client/relaySockets.ts`: the `SocketProvider` mindoomail-facade takes (`connect`, `read`, `write`, `startTls`, `close`), TLS 1.2/1.3 in the browser via `@reclaimprotocol/tls` on WebCrypto.
- `client/strictCertificates.ts`: chain checks the TLS library lacks (issuers must be CAs, leaf must allow `serverAuth`).
- `client/relayFetch.ts`: HTTP/1.1 over the tunnel for CalDAV/CardDAV.

## Development

```bash
npm install
cp .dev.vars.example .dev.vars   # set RELAY_TOKEN; ALLOW_LOOPBACK=1 and extra ALLOWED_PORTS for local tests
npx wrangler dev --port 8797                               # the Worker
npm run dev:node                                           # or: the Node server on :8080 (reads .dev.vars)
npm run typecheck                                          # client, Worker and Node server
npm test                                                   # policy, sessions, tickets, address filter
RELAY_TOKEN=… npx tsx test/e2e-local.ts                    # facade IMAP/SMTP against local Stalwart
RELAY_TOKEN=… npx tsx test/e2e-forged-chain.ts             # forged certificate chain is refused
RELAY_URL=wss://…/v1/tunnel RELAY_TOKEN=… npx tsx test/e2e-remote.ts   # or RELAY_SESSION=… RELAY_ORIGIN=…
```
