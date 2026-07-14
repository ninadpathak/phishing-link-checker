/**
 * The verdict brain: hand Claude the evidence the detonation box collected, get
 * a structured verdict back. Structured output via output_config.format
 * (json_schema) guarantees the response parses — no "please reply in JSON".
 * Copied call shape from cookbook #1's reviewer.ts (same installed SDK).
 */
import Anthropic from "@anthropic-ai/sdk";
import { proxiedFetch } from "./proxy.js";
import { config } from "./config.js";
import type { Evidence, Verdict } from "./types.js";

const VERDICT_SCHEMA = {
  type: "object",
  properties: {
    verdict: {
      type: "string",
      enum: ["phishing", "suspicious", "legitimate"],
      description:
        "phishing = clearly built to steal credentials/money or impersonate a brand; suspicious = several red flags but not conclusive; legitimate = the real, expected site with no meaningful red flags.",
    },
    confidence: {
      type: "number",
      description: "0..1 confidence in the verdict label.",
    },
    reasons: {
      type: "array",
      items: { type: "string" },
      description:
        "3-6 short, concrete, human-readable reasons grounded in the evidence (redirect chain, final domain, forms, brand mismatch, URL tricks). No markdown.",
    },
    indicators: {
      type: "object",
      properties: {
        credentialHarvesting: { type: "boolean" },
        brandImpersonation: { type: "boolean" },
        deceptiveUrl: { type: "boolean" },
        suspiciousRedirects: { type: "boolean" },
      },
      required: ["credentialHarvesting", "brandImpersonation", "deceptiveUrl", "suspiciousRedirects"],
      additionalProperties: false,
    },
  },
  required: ["verdict", "confidence", "reasons", "indicators"],
  additionalProperties: false,
} as const;

const SYSTEM_PROMPT = `You are a phishing-detection analyst. You are given EVIDENCE collected by a
disposable sandbox that visited a URL on the user's behalf (the user never opened it). Decide whether the
destination is phishing, suspicious, or legitimate.

Weigh these signals:
- Credential harvesting: a password or credit-card form, especially one that POSTs to a DIFFERENT registrable
  domain than the page it sits on.
- Brand impersonation: a well-known brand named in the title/body while the registrable domain does not belong
  to that brand.
- Deceptive URL: IP-literal host, punycode/look-alike domain, userinfo "@" trick, excessive subdomains,
  suspicious TLD, http (not https) final URL.
- Suspicious redirects: long redirect chains, or a redirect that lands on a domain unrelated to the input.

Be fair to legitimate sites: a real login page on the brand's OWN domain (e.g. github.com/login has a password
form on github.com) is NOT phishing — a password form alone is normal. Reserve "phishing" for genuine deception.
Ground every reason in the evidence provided. Never invent facts not present in the evidence.`;

export async function getVerdict(evidence: Evidence): Promise<Verdict> {
  const anthropic = new Anthropic({
    apiKey: config.anthropicApiKey(),
    fetch: proxiedFetch,
  });

  const userMessage = [
    "Evidence collected by the detonation sandbox:",
    "```json",
    JSON.stringify(
      {
        inputUrl: evidence.inputUrl,
        finalUrl: evidence.finalUrl,
        finalDomain: evidence.finalDomain,
        httpStatus: evidence.httpStatus,
        redirectChain: evidence.redirects.map((r) => ({ url: r.url, status: r.status })),
        title: evidence.title,
        metaRefresh: evidence.metaRefresh,
        canonical: evidence.canonical,
        faviconHost: evidence.faviconHost,
        forms: evidence.forms,
        indicators: evidence.indicators,
        textSample: evidence.textSample,
        collectorError: evidence.error,
      },
      null,
      2,
    ),
    "```",
    "",
    "Return your structured verdict.",
  ].join("\n");

  const response = await anthropic.messages.create({
    model: config.model,
    max_tokens: 2000,
    system: SYSTEM_PROMPT,
    output_config: { format: { type: "json_schema", schema: VERDICT_SCHEMA } },
    messages: [{ role: "user", content: userMessage }],
  } as any);

  if (response.stop_reason === "refusal") {
    return {
      verdict: "suspicious",
      confidence: 0.3,
      reasons: ["The model's safety layer declined to analyze this page."],
      indicators: { credentialHarvesting: false, brandImpersonation: false, deceptiveUrl: false, suspiciousRedirects: false },
    };
  }
  const text = response.content.find((b: any) => b.type === "text");
  if (!text || text.type !== "text") {
    throw new Error(`no text block in verdict response (stop_reason=${response.stop_reason})`);
  }
  return JSON.parse(text.text) as Verdict;
}
