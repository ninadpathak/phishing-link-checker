/**
 * All configuration comes from the environment. ANTHROPIC_API_KEY arrives as a
 * SEALED value inside the control sandbox: the egress proxy substitutes the
 * real value on outbound requests to api.anthropic.com, so this process never
 * holds a usable Anthropic credential. OPENCOMPUTER_API_KEY is a plain env var
 * (our own infra key, used by the SDK's un-proxied control-plane calls).
 */
import { readFileSync } from "node:fs";

function required(name: string): string {
  const v = process.env[name];
  if (!v) throw new Error(`Missing required env var: ${name}`);
  return v;
}

/**
 * Public HTTPS URL of THIS control box (its preview URL). The detonation box —
 * a separate VM — POSTs evidence back here, so it must be the public URL, not
 * localhost. Bootstrap writes it to data/control-url.txt once the preview URL
 * exists; env wins if set.
 */
function controlPublicUrl(): string {
  if (process.env.CONTROL_PUBLIC_URL) return process.env.CONTROL_PUBLIC_URL.replace(/\/+$/, "");
  try {
    return readFileSync("./data/control-url.txt", "utf8").trim().replace(/\/+$/, "");
  } catch {
    return "";
  }
}

export const config = {
  anthropicApiKey: () => required("ANTHROPIC_API_KEY"),
  // Plain env var; consumed by @opencomputer/sdk's direct (un-proxied) fetch.
  opencomputerApiKey: () => process.env.OPENCOMPUTER_API_KEY || "",

  // The verdict model. Sonnet is fast enough for a live video; never Haiku.
  model: process.env.VERDICT_MODEL || "claude-sonnet-5",

  port: Number(process.env.PORT || 3000),

  // Where the detonation box POSTs evidence back.
  controlPublicUrl,

  // Secret store bound to the control box (sealed ANTHROPIC_API_KEY).
  secretStore: process.env.SECRET_STORE || "phishing-link-checker",

  // Detonation-box idle timeout (seconds). Short — it is single-use.
  detonationTimeoutSec: Number(process.env.DETONATION_TIMEOUT_SEC || 300),

  // Job history mirror, on the control box's persistent disk.
  jobsPath: process.env.JOBS_PATH || "./data/jobs.json",

  // Enable the headless-Chromium screenshot attempt in the detonation box.
  screenshots: process.env.SCREENSHOTS !== "0",

  /**
   * Optional pre-built checkpoint with Playwright + Chromium baked in. When set,
   * detonation boxes boot FROM it (screenshot-ready in ~10s) instead of a bare
   * `base` box. Read from env or data/detonation-checkpoint.txt.
   */
  detonationCheckpoint(): string {
    if (process.env.DETONATION_CHECKPOINT) return process.env.DETONATION_CHECKPOINT.trim();
    try {
      return readFileSync("./data/detonation-checkpoint.txt", "utf8").trim();
    } catch {
      return "";
    }
  },
} as const;
