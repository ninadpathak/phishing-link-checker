/**
 * Push code/UI changes to the already-running control box and restart it.
 * Run from app/:  npm run redeploy
 */
import { Sandbox } from "@opencomputer/sdk";
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";

const state = JSON.parse(readFileSync(new URL("../vm-state.json", import.meta.url)));
const sb = await Sandbox.connect(state.sandboxId);
const APP = "/home/sandbox/app";

execSync("tar --exclude node_modules --exclude data --exclude proof -czf /tmp/upd.tgz src public package.json tsconfig.json", {
  cwd: new URL("..", import.meta.url).pathname,
});
await sb.files.write("/tmp/upd.tgz", readFileSync("/tmp/upd.tgz"));
await sb.exec.run(`pkill -f 'tsx src/server.ts' || true`, { timeout: 20 });
const x = await sb.exec.run(`cd ${APP} && tar xzf /tmp/upd.tgz`, { timeout: 60 });
if (x.exitCode !== 0) throw new Error("extract failed: " + x.stderr);
// Ensure deps are present (in case package.json changed).
await sb.exec.run(`cd ${APP} && npm install`, { timeout: 600 });
await sb.exec.run(`cd ${APP} && nohup npx tsx src/server.ts > ${APP}/server.log 2>&1 &`, { timeout: 30 });
await new Promise((r) => setTimeout(r, 7000));
const h = await sb.exec.run(`curl -s localhost:${state.port}/healthz`, { timeout: 20 });
console.log("health:", h.stdout.trim());
console.log("FRONTEND_URL:", state.FRONTEND_URL);
