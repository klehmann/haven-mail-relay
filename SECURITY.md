# Why the relay cannot read your mail or your passwords

Haven Mail Relay runs in **your** Cloudflare account (or as a Node server on Fly.io or your own machine) and forwards bytes between the Haven web app (PWA) and your mail and calendar servers. This document explains why neither the relay nor its host can see your mail credentials or the content of your mail and calendars, what they *can* see, and how you can check every claim yourself.

## In one sentence

TLS is negotiated **inside your browser**, directly with the mail server, so the Worker only ever forwards encrypted bytes; your password is sent only after the browser has verified the server's certificate, and it travels inside that encrypted channel.

## How a connection works

```
Browser (Haven PWA)                     Worker (your Cloudflare account)        Mail server
 1. open WebSocket  ─────────────────►  check auth, host and port
 2. {"host":"imap.example.com",...}     connect() to imap.example.com:993  ───► TCP
 3. TLS ClientHello  ════════════════►  forward bytes unchanged  ═══════════►  TLS handshake
 4. verify certificate chain + name
 5. LOGIN user password  ════════════►  forward ciphertext  ════════════════►  decrypt, check
```

- **Step 2** tells the Worker *where* to connect. That is all it needs to know.
- **Step 3** is a normal TLS 1.2/1.3 handshake. The key exchange (ECDHE) happens between your browser and the mail server. The session keys never exist outside those two endpoints, so a party that only forwards the bytes (the relay, Cloudflare or Fly.io, your ISP) cannot derive them.
- **Step 4** is where your browser decides whether it is really talking to `imap.example.com`. Only if the certificate chain leads to a trusted root and the name matches does it continue.
- **Step 5** sends the credentials, encrypted with keys the Worker does not have.

The Worker opens its TCP connection with `secureTransport: "off"` (see [`src/worker.ts`](src/worker.ts)). It does not terminate TLS, holds no certificate for your mail server and has no code that parses mail protocols. It copies bytes.

## Why a malicious or modified Worker still cannot read along

Assume the worst: the Worker code was swapped, or Cloudflare itself wants to read your mail. To decrypt the traffic it would have to stand in the middle and present your browser with a certificate for `imap.example.com` that your browser accepts. It cannot:

- **The private key of your mail server is not available to it.** Only the real server can complete the handshake for its own certificate.
- **A certificate it creates itself is rejected.** The browser-side client checks the chain up to the Mozilla root store, the validity dates and the host name ([`client/relaySockets.ts`](client/relaySockets.ts)).
- **A certificate signed by an ordinary website certificate is rejected.** The TLS library we use did not check whether intermediate certificates are actually allowed to issue certificates (`basicConstraints`). Without that check, anyone with a normal certificate for their own domain could sign a fake one for your mail server. Haven adds this check, plus the key-usage checks ([`client/strictCertificates.ts`](client/strictCertificates.ts)). The test [`test/e2e-forged-chain.ts`](test/e2e-forged-chain.ts) builds exactly such a forged chain and shows that the library alone accepts it and the relay client refuses it.
- **Downgrading to plain text does not work.** For servers that use STARTTLS (ports 143 and 587), the client refuses to send a password unless the upgrade to TLS succeeded. A relay that strips the STARTTLS offer gets an error, not a password. This is enforced by the IMAP and SMTP code in Haven (mindoomail-facade), not by the Worker.

## What the relay and its host *can* see

Being honest about metadata matters as much as the encryption:

| Visible to the relay and its host (Cloudflare or Fly.io) | Not visible |
| --- | --- |
| Which server and port you connect to (e.g. `imap.gmx.net:993`) | Your user name and password |
| When, how long and how much data | Mail content, subjects, senders, recipients |
| Your IP address (the mail server sees the relay's instead) | Calendar entries and contacts |
| Your Haven relay identity (which tenant member opened the tunnel) | Anything you type in Haven |
| The certificate the mail server presents (it is sent in clear text in TLS 1.2) | |

Logs in your Cloudflare or Fly.io account can contain the first column, never the second. Everything on this page holds for both: the Node server is the same byte pipe.

## What this does *not* protect against

- **The code that runs in your browser.** The protection above is implemented by the Haven web app. Whoever serves that app could, in principle, ship a version that sends your password elsewhere. That risk exists for every web mail client and is independent of the relay; it is handled by how Haven is built, signed and delivered.
- **A compromised certificate authority** that issues a genuine certificate for your mail server to an attacker. This affects every TLS client, including desktop mail programs.
- **Revocation.** Like most mail clients, the browser-side TLS does not check OCSP or CRLs.
- **Servers behind Cloudflare** cannot be reached from the Worker (`connect()` may not go into Cloudflare's own network). Use the Node server for those; it tunnels them like any other host, still end to end encrypted. There is no plain-text "fetch" mode.

## Protection against misuse of your Worker

Your Worker should not become a free proxy for others:

- **Authentication:** a tunnel opens only with a valid credential. A relay you run yourself uses a shared secret (`RELAY_TOKEN`) that Haven keeps in your tenant's encrypted settings. Mindoo's default relay instead hands out a short-lived session after a Cloudflare Turnstile check (a bot test, usually invisible), and limits sessions and tunnels per IP address; it can also accept tickets that a MindooDB server signs for members of its tenants (`TICKET_PUBLIC_KEYS`). Neither tells the relay who you are.
- **Ports:** only 143, 993, 465, 587 and 443. Port 25 (server-to-server mail, the one spammers want) can never be enabled (Cloudflare also blocks it). Submission ports require a login, so the relay cannot be used to send spam.
- **Targets:** only public DNS names. IP addresses, `localhost` and local names (`*.local`, `*.internal`, …) are refused. On Cloudflare, Workers cannot reach private networks anyway; the Node server (Fly.io, Docker) resolves the name itself and connects only to public addresses, so a public name that points to `10.x`, `fdaa::` or a cloud metadata address is refused. Optionally you can restrict the relay to a list of hosts (`ALLOWED_HOSTS`).

## Check it yourself

- **Read the Worker.** [`src/worker.ts`](src/worker.ts) and [`src/policy.ts`](src/policy.ts) are about 300 lines together. There is no TLS, no protocol parsing and no storage.
- **Compare the deployed code.** In the Cloudflare dashboard (Workers & Pages › haven-mail-relay › Edit code) you can see exactly what runs in your account. On Fly.io the image is built from this repository's [`Dockerfile`](Dockerfile). `GET /v1/status` reports the version.
- **Watch the traffic.** In your browser's developer tools (Network › WS) the frames after the first JSON message are binary TLS records, starting with bytes `16 03` (handshake) and `17 03` (encrypted application data).
- **Run the tests.** `test/e2e-local.ts` uses the real IMAP and SMTP code against a local mail server; `test/e2e-forged-chain.ts` demonstrates the certificate attack and the defence.

## Reporting a vulnerability

Please report security issues privately to Mindoo GmbH instead of opening a public issue.
