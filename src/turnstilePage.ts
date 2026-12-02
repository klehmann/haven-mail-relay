/**
 * `GET /v1/turnstile?origin=<Haven origin>`: a tiny page on the relay's own
 * origin that Haven frames. It runs Cloudflare Turnstile, trades the token
 * for a session (`POST /v1/session`, same origin) and posts the session to
 * the framing Haven with `postMessage`. So Cloudflare's script never runs
 * with Haven's origin, and Haven's script policy stays closed.
 */

function escapeAttribute(value: string): string {
  return value.replace(/[&"<>]/g, (char) => ({ "&": "&amp;", '"': "&quot;", "<": "&lt;", ">": "&gt;" })[char]!);
}

export function turnstilePage(siteKey: string, parentOrigin: string): Response {
  const config = JSON.stringify({ siteKey, parentOrigin }).replace(/</g, "\\u003c");
  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mail relay check</title>
<style>html,body{margin:0;background:transparent;font:13px system-ui,sans-serif;color:#555}#w{display:flex;justify-content:center;padding:4px}</style>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit" async defer onload="start()"></script>
</head>
<body>
<div id="w"></div>
<script>
const config = ${config};
function post(message) { parent.postMessage(Object.assign({ type: "haven-relay-session" }, message), config.parentOrigin); }
function start() {
  turnstile.render("#w", {
    sitekey: config.siteKey,
    appearance: "interaction-only",
    callback: async (token) => {
      try {
        const response = await fetch("/v1/session", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ turnstile: token }),
        });
        const body = await response.json();
        if (!response.ok) throw new Error(body.error || ("HTTP " + response.status));
        post({ session: body.session, expiresAt: body.expiresAt });
      } catch (error) {
        post({ error: String(error && error.message || error) });
      }
    },
    "error-callback": (code) => post({ error: "turnstile " + code }),
    "before-interactive-callback": () => post({ interactive: true }),
  });
}
</script>
</body>
</html>`;
  return new Response(html, {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "no-store",
      "content-security-policy": `default-src 'none'; script-src 'unsafe-inline' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self'; style-src 'unsafe-inline'; frame-ancestors ${escapeAttribute(parentOrigin)}`,
    },
  });
}
