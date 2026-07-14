/**
 * Route ONLY the Anthropic client's fetch through the OpenComputer egress
 * proxy — never the global dispatcher.
 *
 * Two gotchas stacked here (verified live in cookbook #1 and re-confirmed in
 * this build's de-risk (b)):
 *  1. Node's built-in fetch (undici) ignores HTTPS_PROXY, so without help the
 *     sealed ANTHROPIC_API_KEY is sent verbatim to api.anthropic.com. The proxy
 *     is what substitutes the real credential.
 *  2. A GLOBAL undici dispatcher would also force the OpenComputer SDK's own
 *     control-plane calls through the proxy, which 403s every non-allowlisted
 *     host. The SDK relies on plain (un-proxied) global fetch to reach
 *     app.opencomputer.dev, so the proxy MUST stay scoped to the Anthropic
 *     client alone.
 */
import { ProxyAgent, fetch as undiciFetch } from "undici";
import { readFileSync } from "node:fs";

const PROXY_CA = "/usr/local/share/ca-certificates/opensandbox-proxy.crt";

let agent: ProxyAgent | undefined;

function getAgent(): ProxyAgent | undefined {
  if (agent) return agent;
  const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (!proxyUrl) return undefined;
  let ca: Buffer | undefined;
  try {
    ca = readFileSync(PROXY_CA);
  } catch {
    /* not inside a proxied sandbox */
  }
  agent = new ProxyAgent({
    uri: proxyUrl,
    requestTls: ca ? { ca } : undefined,
    proxyTls: ca ? { ca } : undefined,
  });
  return agent;
}

/** Falls back to global fetch outside the sandbox (local dev / Docker). */
export const proxiedFetch: typeof fetch = ((input: any, init: any) => {
  const a = getAgent();
  if (!a) return (globalThis.fetch as any)(input, init);
  return (undiciFetch as any)(input, { ...(init || {}), dispatcher: a });
}) as unknown as typeof fetch;
