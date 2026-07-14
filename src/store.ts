/**
 * In-memory job store mirrored to a JSON file on the control box's persistent
 * disk, so a control-box restart does not wipe history (same durability trick
 * as cookbook #1's dedupe file).
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname } from "node:path";
import { config } from "./config.js";
import type { Evidence, Job, JobEvent } from "./types.js";

export class JobStore {
  private jobs = new Map<string, Job>();
  // Evidence POSTed back by detonation boxes, keyed by job id, awaiting pickup.
  private reported = new Map<string, Evidence>();
  private tokens = new Map<string, string>();

  constructor(private path = config.jobsPath) {
    try {
      const arr = JSON.parse(readFileSync(path, "utf8")) as Job[];
      for (const j of arr) this.jobs.set(j.id, j);
    } catch {
      /* first boot */
    }
  }

  private persist() {
    try {
      mkdirSync(dirname(this.path), { recursive: true });
      const arr = [...this.jobs.values()].sort((a, b) => b.createdAt - a.createdAt).slice(0, 100);
      writeFileSync(this.path, JSON.stringify(arr));
    } catch {
      /* best-effort */
    }
  }

  create(url: string): { job: Job; token: string } {
    const id = "job_" + Math.random().toString(36).slice(2, 10);
    const token = "tok_" + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2);
    const job: Job = { id, url, status: "queued", createdAt: Date.now(), events: [] };
    this.jobs.set(id, job);
    this.tokens.set(id, token);
    this.persist();
    return { job, token };
  }

  get(id: string): Job | undefined {
    return this.jobs.get(id);
  }

  list(limit = 20): Job[] {
    return [...this.jobs.values()].sort((a, b) => b.createdAt - a.createdAt).slice(0, limit);
  }

  event(job: Job, level: JobEvent["level"], msg: string) {
    job.events.push({ t: Date.now(), level, msg });
    console.log(`[${job.id}] ${level.toUpperCase()} ${msg}`);
    this.persist();
  }

  save(job: Job) {
    this.jobs.set(job.id, job);
    this.persist();
  }

  verifyToken(id: string, token: string): boolean {
    const t = this.tokens.get(id);
    return !!t && t === token;
  }

  putReport(id: string, evidence: Evidence) {
    this.reported.set(id, evidence);
  }

  takeReport(id: string): Evidence | undefined {
    const e = this.reported.get(id);
    if (e) this.reported.delete(id);
    return e;
  }
}
