/**
 * Build a reusable "detonation-base" checkpoint with Playwright + Chromium
 * pre-installed in /home/sandbox/detonate, so per-check detonation boxes boot
 * screenshot-ready in seconds instead of paying a ~3-minute install each time.
 *
 * The checkpoint has NO secret store => detonation boxes from it keep open
 * egress + zero credentials. Writes the checkpoint id to detonation-checkpoint.json.
 *
 * Run from app/:  node --env-file=.env scripts/build-detonation-checkpoint.mjs
 */
import { Sandbox } from "@opencomputer/sdk";
import { writeFileSync } from "node:fs";

const DIR = "/home/sandbox/detonate";
const t0 = Date.now();

const sb = await Sandbox.create({ timeout: 900, metadata: { role: "detonation-base-builder" } });
console.log("builder box:", sb.sandboxId);

const check = (r, label) => {
  if (r.exitCode !== 0) throw new Error(`${label} failed (${r.exitCode}): ${(r.stderr || r.stdout).slice(-400)}`);
  return r;
};

check(await sb.exec.run(`mkdir -p ${DIR} && cd ${DIR} && npm init -y >/dev/null && echo ok`, { timeout: 60 }), "init");
console.log("installing playwright…");
check(await sb.exec.run(`cd ${DIR} && npm install playwright >/dev/null 2>&1 && echo ok`, { timeout: 300 }), "npm i playwright");
console.log("installing chromium + deps…");
const pi = await sb.exec.run(`cd ${DIR} && npx playwright install --with-deps chromium 2>&1 | tail -3`, { timeout: 400 });
console.log((pi.stdout + pi.stderr).trim().slice(-300));
if (pi.exitCode !== 0) throw new Error("playwright install failed");

// Smoke test the browser once so the checkpoint is known-good.
const smoke = `import { chromium } from "playwright";
const b = await chromium.launch({ args:["--no-sandbox","--disable-dev-shm-usage"] });
const p = await b.newPage(); await p.goto("about:blank"); const s = await p.screenshot(); await b.close();
console.log("SMOKE_OK", s.length);`;
await sb.files.write(`${DIR}/smoke.mjs`, Buffer.from(smoke));
const sm = check(await sb.exec.run(`cd ${DIR} && node smoke.mjs`, { timeout: 90 }), "smoke");
console.log(sm.stdout.trim());

console.log(`prep took ${Math.round((Date.now() - t0) / 1000)}s — creating checkpoint…`);
const cpT0 = Date.now();
const cp = await sb.createCheckpoint("detonation-base", { kind: "full" });
console.log("checkpoint:", cp.id, "status:", cp.status, `(${Math.round((Date.now() - cpT0) / 1000)}s)`);

writeFileSync(new URL("../detonation-checkpoint.json", import.meta.url), JSON.stringify({ checkpointId: cp.id, createdAt: new Date().toISOString() }, null, 2));
await sb.kill();
console.log("builder killed. checkpointId:", cp.id);
