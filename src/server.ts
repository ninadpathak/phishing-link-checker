/**
 * The control box HTTP server. Runs inside the durable OpenComputer sandbox,
 * exposed on its public preview URL. Serves the UI, accepts check requests,
 * orchestrates the detonation box (src/detonator.ts), and receives the
 * evidence POSTed back by each detonation box.
 *
 * This process holds the SEALED ANTHROPIC_API_KEY (substituted by the egress
 * proxy) and OPENCOMPUTER_API_KEY (plain). It NEVER fetches suspicious URLs.
 */
import http from "node:http";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { config } from "./config.js";
import { JobStore } from "./store.js";
import { runCheck } from "./detonator.js";
import type { Evidence, Job } from "./types.js";

const INDEX_HTML = fileURLToPath(new URL("../public/index.html", import.meta.url));
const MAX_BODY = 8 * 1024 * 1024; // 8MB — evidence may carry a base64 screenshot.

function readBody(req: http.IncomingMessage, limit = MAX_BODY): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on("data", (c: Buffer) => {
      total += c.length;
      if (total > limit) {
        reject(new Error("body too large"));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

function json(res: http.ServerResponse, code: number, body: unknown) {
  const s = JSON.stringify(body);
  res.writeHead(code, { "content-type": "application/json", "content-length": Buffer.byteLength(s) });
  res.end(s);
}

function normalizeUrl(raw: string): string | null {
  let u = (raw || "").trim();
  if (!u) return null;
  if (!/^https?:\/\//i.test(u)) u = "http://" + u;
  try {
    const parsed = new URL(u);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    return parsed.toString();
  } catch {
    return null;
  }
}

function main() {
  const store = new JobStore();
  const controlUrl = config.controlPublicUrl();
  console.log("control public URL:", controlUrl || "(not set yet)");

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url || "/", "http://localhost");
    const path = url.pathname;

    try {
      if (req.method === "GET" && path === "/healthz") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("ok");
        return;
      }

      if (req.method === "GET" && (path === "/" || path === "/index.html")) {
        const html = readFileSync(INDEX_HTML);
        res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-length": html.length });
        res.end(html);
        return;
      }

      if (req.method === "POST" && path === "/api/check") {
        const body = await readBody(req, 64 * 1024);
        let parsed: any;
        try {
          parsed = JSON.parse(body.toString("utf8") || "{}");
        } catch {
          return json(res, 400, { error: "invalid JSON" });
        }
        const normalized = normalizeUrl(parsed.url);
        if (!normalized) return json(res, 400, { error: "provide a valid http(s) URL" });
        const { job, token } = store.create(normalized);
        // Fire and forget; UI polls GET /api/jobs/:id.
        runCheck(store, job, token).catch((e) => console.error("[runCheck]", e));
        return json(res, 202, { jobId: job.id });
      }

      if (req.method === "GET" && path === "/api/jobs") {
        return json(res, 200, { jobs: store.list(20).map(publicJob) });
      }

      const jobMatch = path.match(/^\/api\/jobs\/([\w-]+)$/);
      if (req.method === "GET" && jobMatch) {
        const job = store.get(jobMatch[1]);
        if (!job) return json(res, 404, { error: "no such job" });
        return json(res, 200, publicJob(job));
      }

      const reportMatch = path.match(/^\/api\/report\/([\w-]+)$/);
      if (req.method === "POST" && reportMatch) {
        const jobId = reportMatch[1];
        const auth = (req.headers["authorization"] || "").toString();
        const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
        if (!store.verifyToken(jobId, token)) {
          return json(res, 401, { error: "bad token" });
        }
        const body = await readBody(req);
        let evidence: Evidence;
        try {
          evidence = JSON.parse(body.toString("utf8")) as Evidence;
        } catch {
          return json(res, 400, { error: "invalid evidence JSON" });
        }
        store.putReport(jobId, evidence);
        console.log(`[${jobId}] evidence received via POST from detonation box (bearer token OK)`);
        return json(res, 200, { ok: true });
      }

      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
    } catch (e) {
      console.error("[server]", e);
      if (!res.headersSent) json(res, 500, { error: String((e as Error)?.message || e) });
    }
  });

  server.listen(config.port, () => {
    console.log(`phishing-link-checker control box listening on :${config.port} (verdict model ${config.model})`);
  });
}

/** The per-job secret token is stored separately, so the Job is safe to expose as-is. */
function publicJob(job: Job): Job {
  return job;
}

main();
