/**
 * THE COLLECTOR — runs INSIDE a disposable detonation box (zero credentials,
 * open egress). It visits the suspicious URL, follows redirects, scrapes
 * evidence, computes phishing indicators, and POSTs the evidence back to the
 * control box's public preview URL with a one-time bearer token.
 *
 * This file is uploaded verbatim into each detonation box and run with:
 *   TARGET_URL, REPORT_URL, REPORT_TOKEN, JOB_ID  (+ optional SHOT=1)
 *
 * Design rules from the brief:
 *  - No dependencies: only Node builtins + global fetch (so the box needs no
 *    npm install and boots fast).
 *  - Hard timeout; ALWAYS POST something back (even { error }); never crash
 *    silently. Also prints the evidence JSON to stdout as a fallback channel.
 */
import { execFileSync } from "node:child_process";

const TARGET_URL = process.env.TARGET_URL || "";
const REPORT_URL = process.env.REPORT_URL || "";
const REPORT_TOKEN = process.env.REPORT_TOKEN || "";
const WANT_SHOT = process.env.SHOT === "1";
const MAX_REDIRECTS = 10;
const MAX_HTML = 200 * 1024;
const HARD_TIMEOUT_MS = 45_000;

const BRANDS = [
  "paypal", "microsoft", "office365", "outlook", "apple", "icloud", "google",
  "gmail", "amazon", "netflix", "facebook", "instagram", "linkedin", "chase",
  "wells fargo", "bank of america", "citibank", "coinbase", "binance", "metamask",
  "dhl", "fedex", "ups", "usps", "irs", "dropbox", "docusign", "steam",
];
const SUSPICIOUS_TLDS = [
  "zip", "mov", "xyz", "top", "click", "link", "gq", "cf", "tk", "ml", "ga",
  "work", "country", "kim", "loan", "date", "review", "party", "science",
];

function registrableDomain(host) {
  if (!host) return "";
  const h = host.toLowerCase().replace(/\.$/, "");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) return h;
  const parts = h.split(".");
  if (parts.length <= 2) return h;
  const two = ["co", "com", "org", "net", "gov", "edu", "ac"];
  if (two.includes(parts[parts.length - 2]) && parts[parts.length - 1].length === 2) {
    return parts.slice(-3).join(".");
  }
  return parts.slice(-2).join(".");
}

function safeHost(u) {
  try {
    return new URL(u).hostname;
  } catch {
    return "";
  }
}

async function followRedirects(startUrl) {
  const redirects = [];
  let url = startUrl;
  let finalStatus = 0;
  let lastResponse = null;
  for (let i = 0; i < MAX_REDIRECTS; i++) {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 15_000);
    let resp;
    try {
      resp = await fetch(url, {
        redirect: "manual",
        signal: ctrl.signal,
        headers: {
          "user-agent":
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
          accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
      });
    } finally {
      clearTimeout(t);
    }
    finalStatus = resp.status;
    const loc = resp.headers.get("location");
    if (resp.status >= 300 && resp.status < 400 && loc) {
      const next = new URL(loc, url).toString();
      redirects.push({ url, status: resp.status, location: next });
      url = next;
      continue;
    }
    redirects.push({ url, status: resp.status });
    lastResponse = resp;
    break;
  }
  return { finalUrl: url, finalStatus, redirects, response: lastResponse };
}

function parseHtml(html, finalUrl) {
  const lc = html.toLowerCase();
  const titleMatch = html.match(/<title[^>]*>([\s\S]*?)<\/title>/i);
  const title = titleMatch ? titleMatch[1].replace(/\s+/g, " ").trim().slice(0, 300) : "";

  const metaRefreshMatch = html.match(/<meta[^>]+http-equiv=["']?refresh["']?[^>]*content=["']?([^"'>]+)/i);
  const metaRefresh = metaRefreshMatch ? metaRefreshMatch[1].trim().slice(0, 300) : undefined;

  const canonMatch = html.match(/<link[^>]+rel=["']?canonical["']?[^>]*href=["']([^"']+)/i);
  const canonical = canonMatch ? canonMatch[1].trim().slice(0, 300) : undefined;

  const favMatch = html.match(/<link[^>]+rel=["'][^"']*icon[^"']*["'][^>]*href=["']([^"']+)/i);
  let faviconHost;
  if (favMatch) {
    try {
      faviconHost = new URL(favMatch[1], finalUrl).hostname;
    } catch {}
  }

  const pageHost = safeHost(finalUrl);
  const pageDomain = registrableDomain(pageHost);

  const forms = [];
  const formRe = /<form\b([^>]*)>([\s\S]*?)<\/form>/gi;
  let m;
  while ((m = formRe.exec(html)) && forms.length < 20) {
    const attrs = m[1];
    const inner = m[2];
    const actionMatch = attrs.match(/action=["']([^"']*)/i);
    const methodMatch = attrs.match(/method=["']([^"']*)/i);
    let action = actionMatch ? actionMatch[1] : finalUrl;
    let actionAbs = finalUrl;
    try {
      actionAbs = new URL(action || finalUrl, finalUrl).toString();
    } catch {}
    const innerLc = inner.toLowerCase();
    const hasPassword = /type=["']?password/i.test(inner);
    const hasCreditCard =
      /(card ?number|credit ?card|cardnumber|cc-number|ccnum|cvv|cvc|card-number)/i.test(innerLc) ||
      /autocomplete=["']?cc-number/i.test(inner);
    const actionDomain = registrableDomain(safeHost(actionAbs));
    const crossDomain = !!actionDomain && !!pageDomain && actionDomain !== pageDomain;
    forms.push({
      action: actionAbs.slice(0, 300),
      method: (methodMatch ? methodMatch[1] : "get").toLowerCase(),
      hasPassword,
      hasCreditCard,
      crossDomain,
    });
  }

  // Visible-ish text sample (strip tags), capped.
  const text = html
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  const textSample = text.slice(0, 3000);

  const brandMentioned = BRANDS.filter((b) => lc.includes(b) || title.toLowerCase().includes(b));
  const brandDomainMismatch =
    brandMentioned.length > 0 &&
    !brandMentioned.some((b) => pageDomain.includes(b.replace(/\s+/g, "")));

  return { title, metaRefresh, canonical, faviconHost, forms, textSample, brandMentioned, brandDomainMismatch, pageHost, pageDomain };
}

function urlIndicators(inputUrl, finalUrl, redirects) {
  const host = safeHost(finalUrl) || safeHost(inputUrl);
  const domain = registrableDomain(host);
  const ipLiteralHost = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
  const punycodeHost = host.includes("xn--");
  let userinfoInUrl = false;
  try {
    const u = new URL(inputUrl);
    userinfoInUrl = !!u.username || !!u.password;
  } catch {}
  const excessiveSubdomains = host.split(".").length > 4;
  const tld = host.split(".").pop() || "";
  const suspiciousTld = SUSPICIOUS_TLDS.includes(tld.toLowerCase());
  const manyRedirects = redirects.length > 3;
  const insecureFinal = finalUrl.startsWith("http://");
  return { host, domain, ipLiteralHost, punycodeHost, userinfoInUrl, excessiveSubdomains, suspiciousTld, manyRedirects, insecureFinal };
}

async function captureScreenshot(url) {
  // Stretch goal: headless Chromium via playwright, if present in the image.
  // Time-boxed and fully optional; any failure returns undefined cleanly.
  try {
    const { chromium } = await import("playwright");
    const browser = await chromium.launch({ args: ["--no-sandbox", "--disable-dev-shm-usage"] });
    const page = await browser.newPage({ viewport: { width: 1280, height: 800 } });
    await page.goto(url, { waitUntil: "domcontentloaded", timeout: 15_000 }).catch(() => {});
    await page.waitForTimeout(1200);
    const buf = await page.screenshot({ type: "jpeg", quality: 60 });
    await browser.close();
    return buf.toString("base64");
  } catch (e) {
    return undefined;
  }
}

async function collect() {
  const { finalUrl, finalStatus, redirects, response } = await followRedirects(TARGET_URL);
  let html = "";
  if (response) {
    try {
      const reader = response.body?.getReader?.();
      if (reader) {
        const chunks = [];
        let total = 0;
        while (total < MAX_HTML) {
          const { done, value } = await reader.read();
          if (done) break;
          chunks.push(value);
          total += value.length;
        }
        html = Buffer.concat(chunks).toString("utf8").slice(0, MAX_HTML);
        try {
          await reader.cancel();
        } catch {}
      } else {
        html = (await response.text()).slice(0, MAX_HTML);
      }
    } catch {
      html = "";
    }
  }

  const parsed = parseHtml(html, finalUrl);
  const u = urlIndicators(TARGET_URL, finalUrl, redirects);

  const indicators = {
    hasPasswordForm: parsed.forms.some((f) => f.hasPassword),
    hasCreditCardForm: parsed.forms.some((f) => f.hasCreditCard),
    formCrossDomain: parsed.forms.some((f) => f.crossDomain),
    brandMentioned: parsed.brandMentioned,
    brandDomainMismatch: parsed.brandDomainMismatch,
    ipLiteralHost: u.ipLiteralHost,
    punycodeHost: u.punycodeHost,
    userinfoInUrl: u.userinfoInUrl,
    excessiveSubdomains: u.excessiveSubdomains,
    suspiciousTld: u.suspiciousTld,
    manyRedirects: u.manyRedirects,
    insecureFinal: u.insecureFinal,
  };

  let screenshotBase64;
  if (WANT_SHOT) {
    screenshotBase64 = await captureScreenshot(finalUrl);
  }

  return {
    inputUrl: TARGET_URL,
    finalUrl,
    finalDomain: u.domain,
    redirects,
    httpStatus: finalStatus,
    title: parsed.title,
    metaRefresh: parsed.metaRefresh,
    canonical: parsed.canonical,
    faviconHost: parsed.faviconHost,
    forms: parsed.forms,
    indicators,
    textSample: parsed.textSample,
    screenshotBase64,
    collectedAt: new Date().toISOString(),
  };
}

async function report(evidence) {
  console.log("EVIDENCE_JSON_START");
  console.log(JSON.stringify(evidence));
  console.log("EVIDENCE_JSON_END");
  if (!REPORT_URL) return;
  try {
    const r = await fetch(REPORT_URL, {
      method: "POST",
      headers: { "content-type": "application/json", authorization: `Bearer ${REPORT_TOKEN}` },
      body: JSON.stringify(evidence),
    });
    console.log("REPORT_POST_STATUS", r.status);
  } catch (e) {
    console.log("REPORT_POST_ERROR", String(e?.message || e));
  }
}

async function main() {
  const timeout = new Promise((resolve) =>
    setTimeout(() => resolve({ __timeout: true }), HARD_TIMEOUT_MS),
  );
  const result = await Promise.race([collect().catch((e) => ({ __error: String(e?.message || e) })), timeout]);

  if (result && result.__timeout) {
    await report({
      inputUrl: TARGET_URL,
      finalUrl: TARGET_URL,
      finalDomain: registrableDomain(safeHost(TARGET_URL)),
      redirects: [],
      httpStatus: 0,
      title: "",
      forms: [],
      indicators: {},
      textSample: "",
      collectedAt: new Date().toISOString(),
      error: "collector hard timeout (45s)",
    });
    return;
  }
  if (result && result.__error) {
    await report({
      inputUrl: TARGET_URL,
      finalUrl: TARGET_URL,
      finalDomain: registrableDomain(safeHost(TARGET_URL)),
      redirects: [],
      httpStatus: 0,
      title: "",
      forms: [],
      indicators: {},
      textSample: "",
      collectedAt: new Date().toISOString(),
      error: result.__error,
    });
    return;
  }
  await report(result);
}

main().then(
  () => process.exit(0),
  (e) => {
    console.log("FATAL", String(e?.message || e));
    process.exit(1);
  },
);
