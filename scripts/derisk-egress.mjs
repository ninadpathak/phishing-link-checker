/**
 * De-risk (a): prove a fresh ephemeral sandbox with NO secret store has open
 * egress — i.e. a detonation box can visit arbitrary external URLs.
 *
 * Run from app/:  node --env-file=.env scripts/derisk-egress.mjs
 */
import { Sandbox } from "@opencomputer/sdk";

const sb = await Sandbox.create({ timeout: 300, metadata: { role: "derisk-egress" } });
console.log("sandbox:", sb.sandboxId, "status:", sb.status, "(no secretStore)");
try {
  const hosts = await sb.getAllowedHosts().catch((e) => ({ error: String(e.message) }));
  console.log("getAllowedHosts:", JSON.stringify(hosts));

  for (const url of ["https://example.com/", "https://github.com/login", "https://www.wikipedia.org/"]) {
    const r = await sb.exec.run(
      `curl -sS -o /dev/null -w '%{http_code} %{url_effective} redirects=%{num_redirects}' -L --max-time 20 '${url}'`,
      { timeout: 30 },
    );
    console.log(url, "->", r.exitCode === 0 ? r.stdout.trim() : `FAIL exit=${r.exitCode} ${r.stderr.slice(0, 200)}`);
  }

  // Also prove node-level fetch works (the collector will use fetch, not curl).
  const nodeVer = await sb.exec.run(`node -e "fetch('https://example.com').then(r=>console.log('node fetch status', r.status))"`, { timeout: 30 });
  console.log("node fetch:", (nodeVer.stdout + nodeVer.stderr).trim());
} finally {
  await sb.kill();
  console.log("killed:", sb.sandboxId);
  const gone = await Sandbox.connect(sb.sandboxId).then((s) => `still connectable status=${s.status}`, (e) => `connect failed (expected): ${String(e.message).slice(0, 120)}`);
  console.log("post-kill check:", gone);
}
