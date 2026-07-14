/**
 * De-risk (b): prove the OpenComputer SDK can create + kill a sandbox FROM
 * INSIDE another sandbox (the future control box), while that control box is
 * bound to a secret store (sealed ANTHROPIC_API_KEY + egress allowlist).
 *
 * Open questions this answers empirically:
 *   1. Can the SDK reach its control plane (app.opencomputer.dev) from inside
 *      a proxied sandbox WITHOUT app.opencomputer.dev on the egress allowlist?
 *      (Cookbook #1 suggests non-proxied direct egress may bypass the
 *      allowlist — node fetch ignores HTTPS_PROXY.)
 *   2. Does curl (which honors HTTPS_PROXY) get 403'd for non-allowlisted
 *      hosts — i.e. is the allowlist enforced only on proxied traffic?
 *
 * Run from app/:  node --env-file=.env scripts/derisk-inside-sdk.mjs
 */
import { Sandbox, SecretStore } from "@opencomputer/sdk";

const STORE = "phishing-link-checker";
const EGRESS = ["api.anthropic.com", "registry.npmjs.org", "*.npmjs.org", "nodejs.org", "*.nodejs.org"];

const stores = await SecretStore.list();
let store = stores.find((s) => s.name === STORE);
if (!store) store = await SecretStore.create({ name: STORE, egressAllowlist: EGRESS });
else await SecretStore.update(store.id, { egressAllowlist: EGRESS });
await SecretStore.setSecret(store.id, "ANTHROPIC_API_KEY", process.env.ANTHROPIC_API_KEY, {
  allowedHosts: ["api.anthropic.com"],
});
console.log("secret store ready:", STORE, "| egress:", EGRESS.join(","));

const sb = await Sandbox.create({
  timeout: 600,
  secretStore: STORE,
  metadata: { role: "derisk-inside-sdk" },
  envs: { OPENCOMPUTER_API_KEY: process.env.OPENCOMPUTER_API_KEY },
});
console.log("control-like sandbox:", sb.sandboxId, "status:", sb.status);

try {
  // Characterize egress from a proxied sandbox.
  const probes = [
    ["curl app.opencomputer.dev (proxied path?)", `curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://app.opencomputer.dev/`],
    ["curl example.com (NOT allowlisted)", `curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://example.com/`],
    ["curl api.anthropic.com (allowlisted)", `curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://api.anthropic.com/`],
    ["node fetch example.com (ignores HTTPS_PROXY)", `node -e "fetch('https://example.com').then(r=>console.log(r.status)).catch(e=>console.log('ERR',e.cause?.code||e.message))"`],
    ["env proxy vars", `env | grep -i proxy | sed 's/=.*/=set/'`],
  ];
  for (const [label, cmd] of probes) {
    const r = await sb.exec.run(cmd, { timeout: 30 });
    console.log(`${label}: exit=${r.exitCode} out=${(r.stdout + " " + r.stderr).trim().slice(0, 200)}`);
  }

  // Install the SDK inside and create+kill a child sandbox from within.
  const inst = await sb.exec.run(`mkdir -p /home/sandbox/t && cd /home/sandbox/t && npm init -y >/dev/null && npm install @opencomputer/sdk >/dev/null 2>&1 && echo installed`, { timeout: 300 });
  console.log("npm install inside:", inst.exitCode === 0 ? inst.stdout.trim() : `FAIL ${inst.stderr.slice(-300)}`);

  const inner = `
import { Sandbox } from "@opencomputer/sdk";
const child = await Sandbox.create({ timeout: 120, metadata: { role: "derisk-child" } });
console.log("CHILD_CREATED", child.sandboxId, child.status);
const r = await child.exec.run("curl -sS -o /dev/null -w '%{http_code}' --max-time 15 https://example.com/", { timeout: 30 });
console.log("CHILD_EGRESS example.com ->", r.stdout.trim());
await child.kill();
console.log("CHILD_KILLED", child.sandboxId);
const again = await Sandbox.connect(child.sandboxId).then(s => "status=" + s.status, e => "connect-error " + String(e.message).slice(0,80));
console.log("CHILD_POST_KILL", again);
`;
  await sb.files.write("/home/sandbox/t/inner.mjs", inner);
  const run = await sb.exec.run(`cd /home/sandbox/t && node inner.mjs`, { timeout: 240 });
  console.log("--- inner (SDK from inside sandbox) ---");
  console.log((run.stdout + run.stderr).trim());
  console.log("inner exit:", run.exitCode);
} finally {
  await sb.kill();
  console.log("killed control-like sandbox:", sb.sandboxId);
}
