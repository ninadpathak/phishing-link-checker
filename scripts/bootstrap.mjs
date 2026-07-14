/**
 * Host-side bootstrap: stand up the durable phishing-link-checker CONTROL BOX.
 *
 * Network model (verified in cookbook #1 + this build's de-risks):
 *  - The control box is bound to a secret store that seals ANTHROPIC_API_KEY and
 *    enforces an egress allowlist. The sealed key is substituted by the host-side
 *    MITM proxy; the VM only ever sees a placeholder.
 *  - OPENCOMPUTER_API_KEY is passed as a PLAIN env var. The OC SDK reaches its
 *    control plane via un-proxied global fetch, so it is not subject to the
 *    allowlist and needs no host on it (de-risk (b)).
 *  - The control box spawns disposable detonation boxes (no secret store) per check.
 *
 * Run from app/:  npm run deploy   (loads .env via node --env-file)
 */
import { Sandbox, SecretStore } from "@opencomputer/sdk";
import { execSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";

const STORE = process.env.SECRET_STORE || "phishing-link-checker";
// Allowlist governs ONLY proxy-routed traffic (the Anthropic SDK). npm/node are
// for `npm install` inside the box. The OC SDK bypasses the proxy entirely.
const EGRESS = [
  "api.anthropic.com",
  "registry.npmjs.org",
  "*.npmjs.org",
  "nodejs.org",
  "*.nodejs.org",
];
const APP_DIR = "/home/sandbox/app";
const PORT = Number(process.env.PORT || 3000);

function need(n) {
  if (!process.env[n]) throw new Error(`missing env ${n}`);
  return process.env[n];
}
function check(r, label) {
  if (r.exitCode !== 0)
    throw new Error(`${label} failed (exit ${r.exitCode}): ${(r.stderr || r.stdout).slice(-600)}`);
  return r;
}

async function main() {
  const anthropicKey = need("ANTHROPIC_API_KEY");
  const ocKey = need("OPENCOMPUTER_API_KEY");

  // 1. Secret store: sealed ANTHROPIC_API_KEY + egress allowlist.
  const stores = await SecretStore.list();
  let store = stores.find((s) => s.name === STORE);
  if (!store) store = await SecretStore.create({ name: STORE, egressAllowlist: EGRESS });
  else await SecretStore.update(store.id, { egressAllowlist: EGRESS });
  await SecretStore.setSecret(store.id, "ANTHROPIC_API_KEY", anthropicKey, {
    allowedHosts: ["api.anthropic.com"],
  });
  console.log("secret store ready:", STORE, "| egress:", EGRESS.join(","));

  // 2. Durable control box (timeout: 0 = persistent). ANTHROPIC_API_KEY arrives
  //    SEALED from the store; OPENCOMPUTER_API_KEY is a plain env var.
  const sb = await Sandbox.create({
    timeout: 0,
    secretStore: STORE,
    metadata: { role: "phishing-control-box" },
    envs: {
      OPENCOMPUTER_API_KEY: ocKey,
      PORT: String(PORT),
      SECRET_STORE: STORE,
      JOBS_PATH: `${APP_DIR}/data/jobs.json`,
      ...(process.env.VERDICT_MODEL ? { VERDICT_MODEL: process.env.VERDICT_MODEL } : {}),
      ...(process.env.SCREENSHOTS ? { SCREENSHOTS: process.env.SCREENSHOTS } : {}),
    },
  });
  console.log("control box:", sb.sandboxId, "status:", sb.status);

  // Prove ANTHROPIC_API_KEY is sealed (never the real value) inside the VM.
  const sealed = await sb.exec.run(`echo "$ANTHROPIC_API_KEY" | head -c 14`, { timeout: 20 });
  console.log("ANTHROPIC_API_KEY in VM starts with:", sealed.stdout.trim(), "(sealed placeholder, not the real key)");

  // 3. Upload the app and install deps.
  execSync(
    "tar --exclude node_modules --exclude data --exclude proof -czf /tmp/phishing-app.tgz src public package.json tsconfig.json",
    { cwd: new URL("..", import.meta.url).pathname },
  );
  await sb.files.write("/tmp/app.tgz", readFileSync("/tmp/phishing-app.tgz"));
  check(await sb.exec.run(`mkdir -p ${APP_DIR} && tar xzf /tmp/app.tgz -C ${APP_DIR}`, { timeout: 60 }), "extract");
  check(await sb.exec.run(`cd ${APP_DIR} && npm install`, { timeout: 600 }), "npm install");
  console.log("deps installed");

  // 4. Public preview URL FIRST (deterministic host), so the control box can tell
  //    each detonation box where to POST evidence back.
  await sb.createPreviewURL({ port: PORT }).catch(() => {});
  const frontendUrl = `https://${sb.getPreviewDomain(PORT)}/`;
  await sb.exec.run(`mkdir -p ${APP_DIR}/data && printf '%s' ${JSON.stringify(frontendUrl.replace(/\/+$/, ""))} > ${APP_DIR}/data/control-url.txt`, { timeout: 20 });
  console.log("control public URL:", frontendUrl);

  // If a Chromium-preloaded detonation checkpoint exists, wire it so detonation
  // boxes boot screenshot-ready. Optional — omit for a bare (no-screenshot) box.
  try {
    const cp = JSON.parse(readFileSync(new URL("../detonation-checkpoint.json", import.meta.url)));
    if (cp.checkpointId) {
      await sb.exec.run(`printf '%s' ${JSON.stringify(cp.checkpointId)} > ${APP_DIR}/data/detonation-checkpoint.txt`, { timeout: 20 });
      console.log("detonation checkpoint wired:", cp.checkpointId);
    }
  } catch {
    console.log("no detonation checkpoint (screenshots disabled) — bare detonation boxes");
  }

  // 5. Start the server, wait, health-check.
  await sb.exec.run(`cd ${APP_DIR} && nohup npx tsx src/server.ts > ${APP_DIR}/server.log 2>&1 &`, { timeout: 30 });
  await new Promise((r) => setTimeout(r, 7000));
  const health = await sb.exec.run(`curl -s localhost:${PORT}/healthz`, { timeout: 20 });
  if (health.stdout.trim() !== "ok") {
    const log = await sb.exec.run(`tail -80 ${APP_DIR}/server.log`, { timeout: 20 });
    console.log("SERVER LOG:\n" + log.stdout + log.stderr);
    throw new Error("server did not become healthy");
  }
  console.log("health: ok");

  const state = {
    sandboxId: sb.sandboxId,
    FRONTEND_URL: frontendUrl,
    secretStore: STORE,
    port: PORT,
    verdictModel: process.env.VERDICT_MODEL || "claude-sonnet-5",
    bootstrappedAt: new Date().toISOString(),
  };
  writeFileSync(new URL("../vm-state.json", import.meta.url), JSON.stringify(state, null, 2));
  console.log("FRONTEND_URL:", frontendUrl);
  console.log("SANDBOX_ID:", sb.sandboxId);
  console.log("state written to vm-state.json");
}

main().catch((e) => {
  console.error("BOOTSTRAP FAILED:", e.message);
  process.exit(1);
});
