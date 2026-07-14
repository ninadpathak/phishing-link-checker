/**
 * Orchestrates a single check FROM THE CONTROL BOX. It spins up a fresh
 * disposable detonation box (NO secret store => zero credentials, open egress),
 * uploads the collector, runs it, receives the evidence (via the box's POST
 * back, with a stdout fallback), destroys the box, verifies it is gone, then
 * asks Claude for a verdict.
 *
 * The control box NEVER fetches the suspicious URL itself — that is the whole
 * security story. The SDK's control-plane calls use plain (un-proxied) fetch,
 * so they are NOT subject to the sealed-secret egress allowlist (verified in
 * de-risk (b)); do not install a global undici dispatcher here.
 */
import { Sandbox } from "@opencomputer/sdk";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { config } from "./config.js";
import { getVerdict } from "./verdict.js";
import type { JobStore } from "./store.js";
import type { Evidence, Job } from "./types.js";

const COLLECTOR_PATH = fileURLToPath(new URL("./detonate.mjs", import.meta.url));
const BOX_APP_DIR = "/home/sandbox/detonate";

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

/** Poll for evidence POSTed back by the detonation box, up to timeoutMs. */
async function waitForReport(store: JobStore, jobId: string, timeoutMs: number): Promise<Evidence | undefined> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const e = store.takeReport(jobId);
    if (e) return e;
    await sleep(300);
  }
  return undefined;
}

function parseEvidenceFromStdout(stdout: string): Evidence | undefined {
  const start = stdout.indexOf("EVIDENCE_JSON_START");
  const end = stdout.indexOf("EVIDENCE_JSON_END");
  if (start === -1 || end === -1 || end < start) return undefined;
  const json = stdout.slice(start + "EVIDENCE_JSON_START".length, end).trim();
  try {
    return JSON.parse(json) as Evidence;
  } catch {
    return undefined;
  }
}

export async function runCheck(store: JobStore, job: Job, token: string): Promise<void> {
  job.status = "running";
  store.event(job, "info", `Job accepted for ${job.url}`);
  const collector = readFileSync(COLLECTOR_PATH, "utf8");
  const controlUrl = config.controlPublicUrl();
  const reportUrl = controlUrl ? `${controlUrl}/api/report/${job.id}` : "";

  let sb: Sandbox | undefined;
  try {
    store.event(job, "info", "Spinning up a disposable detonation sandbox (no credentials)…");
    const checkpoint = config.detonationCheckpoint();
    if (checkpoint) {
      // Boot from the Chromium-preloaded checkpoint (no secretStore => open egress,
      // zero credentials, screenshot-ready in seconds). Fall back to a bare box.
      try {
        sb = await Sandbox.createFromCheckpoint(checkpoint, {
          timeout: config.detonationTimeoutSec,
        });
      } catch (e) {
        console.warn(`[${job.id}] checkpoint boot failed, using bare box: ${(e as Error).message}`);
      }
    }
    if (!sb) {
      sb = await Sandbox.create({
        timeout: config.detonationTimeoutSec,
        metadata: { role: "detonation", jobId: job.id },
      });
    }
    job.detonationSandboxId = sb.sandboxId;
    store.event(job, "good", `Detonation box ${sb.sandboxId} booted — zero secrets, open egress`);
    store.save(job);

    // Upload the self-contained collector (Playwright is already present in the
    // checkpoint image; a bare box simply skips the screenshot).
    await sb.exec.run(`mkdir -p ${BOX_APP_DIR}`, { timeout: 20 });
    await sb.files.write(`${BOX_APP_DIR}/detonate.mjs`, Buffer.from(collector));

    store.event(job, "info", "Visiting the link inside the disposable sandbox…");
    const shot = config.screenshots ? "1" : "0";
    const env =
      `TARGET_URL=${JSON.stringify(job.url)} ` +
      `REPORT_URL=${JSON.stringify(reportUrl)} ` +
      `REPORT_TOKEN=${JSON.stringify(token)} ` +
      `JOB_ID=${JSON.stringify(job.id)} ` +
      `SHOT=${shot}`;

    // Run the collector; it POSTs evidence back while running and also prints it.
    const runPromise = sb.exec.run(`cd ${BOX_APP_DIR} && ${env} node detonate.mjs`, { timeout: 90 });
    // Race the POST-back (fast path) against the exec completing.
    const reported = await waitForReport(store, job.id, 80_000);
    const run = await runPromise.catch((e) => ({ exitCode: 1, stdout: "", stderr: String(e?.message || e) } as any));

    let evidence: Evidence | undefined = reported;
    let channel = reported ? "post-back" : "";
    if (!evidence) {
      evidence = store.takeReport(job.id);
      if (evidence) channel = "post-back";
    }
    if (!evidence) {
      evidence = parseEvidenceFromStdout((run.stdout || "") + (run.stderr || ""));
      if (evidence) channel = "stdout-fallback";
    }
    if (channel) console.log(`[${job.id}] evidence channel: ${channel}`);

    if (!evidence) {
      throw new Error(
        `no evidence from detonation box (exit ${run.exitCode}): ${(run.stderr || run.stdout || "").slice(-400)}`,
      );
    }

    if (evidence.error) {
      store.event(job, "warn", `Collector reported a problem: ${evidence.error}`);
    }
    const nRedir = Math.max(0, (evidence.redirects?.length || 1) - 1);
    store.event(job, "good", `${nRedir} redirect(s) followed — final URL ${evidence.finalUrl}`);
    const flagBits = [
      evidence.indicators?.hasPasswordForm ? "password form" : null,
      evidence.indicators?.formCrossDomain ? "cross-domain form post" : null,
      evidence.indicators?.brandDomainMismatch ? "brand/domain mismatch" : null,
      evidence.title ? `title "${evidence.title.slice(0, 60)}"` : null,
    ].filter(Boolean);
    store.event(job, "info", `Evidence captured — ${flagBits.length ? flagBits.join(", ") : "page contents recorded"}`);
    if (evidence.screenshotBase64) {
      store.event(job, "good", "Screenshot captured inside the sandbox");
    }
    job.evidence = evidence;
    store.save(job);

    // Destroy the detonation box.
    store.event(job, "info", "Destroying the detonation sandbox…");
    await sb.kill();
    // Verify it is really gone.
    const gone = await Sandbox.connect(sb.sandboxId).then(
      (s) => s.status !== "running",
      () => true,
    );
    job.detonationDestroyed = gone;
    store.event(job, gone ? "good" : "warn", `Detonation box ${sb.sandboxId} destroyed${gone ? " (confirmed not running)" : ""}`);
    sb = undefined;
    store.save(job);

    // Verdict.
    store.event(job, "info", "Asking Claude for a verdict…");
    const verdict = await getVerdict(evidence);
    job.verdict = verdict;
    job.status = "done";
    job.finishedAt = Date.now();
    const lvl = verdict.verdict === "phishing" ? "bad" : verdict.verdict === "suspicious" ? "warn" : "good";
    store.event(job, lvl, `Verdict: ${verdict.verdict.toUpperCase()} (${Math.round(verdict.confidence * 100)}% confidence)`);
    store.save(job);
  } catch (e) {
    job.status = "error";
    job.error = String((e as Error)?.message || e);
    job.finishedAt = Date.now();
    store.event(job, "bad", `Check failed: ${job.error}`);
    store.save(job);
  } finally {
    // Never leak a detonation box.
    if (sb) {
      try {
        await sb.kill();
        job.detonationDestroyed = true;
        store.event(job, "info", `Cleaned up detonation box ${sb.sandboxId}`);
        store.save(job);
      } catch {
        /* ignore */
      }
    }
  }
}
