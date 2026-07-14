# Detonate a phishing link in a disposable cloud box, so you never open it

You know the text. "Your package is on hold, confirm your address." "Unusual sign-in, verify now." A link sitting right there, one tap away. I get a few of these a month, and every single time there is a half-second where I want to just tap it and see where it goes. And every single time, tapping it is the scam.

That is the annoying thing about a suspicious link. The only way to really know what it is, is to open it and look. But opening it is the whole attack. So I wanted a way to open these links somewhere that is very much not my phone or my laptop, look at what loads, and get an answer, without ever putting my own machine anywhere near it.

Here is what I ended up building. You paste a link, a throwaway computer in the cloud opens it for you, looks around, takes a picture, and reports back. Then that computer is destroyed and Claude tells you whether the link is a scam. You watch the whole thing happen live:

![The link checker running: the pipeline lights up, a disposable box is created and destroyed, and the verdict comes back PHISHING with reasons and a screenshot of the page](assets/demo.gif)

This is the second thing I have built on [OpenComputer](https://opencomputer.dev), which rents you real Linux computers in the cloud that you can spin up and throw away in seconds. The first was a code reviewer; you can see [a review it left](https://github.com/ninadpathak/pr-review-agent-demo/pull/1) on a test pull request. OpenComputer's blog has more builds in this vein, like [an email agent that triages junk security reports](https://opencomputer.dev/blog/email-security-triage-agent) and a good argument for [treating these cloud boxes as throwaway](https://opencomputer.dev/blog/stop-treating-sandboxes-as-cattle), which is the whole idea this leans on.

## What you'll build

One web page. You paste a link and hit check. A live feed shows each step as it happens: a fresh throwaway computer boots up, opens the link, follows any redirects, reads the page, takes a screenshot, and gets shut down. Then a verdict card slides in: scam, suspicious, or safe, with a confidence bar, a few plain reasons, and the screenshot of a page you never actually loaded.

![The link checker's home page: a link box, the three-step pipeline diagram, and an empty live feed and verdict panel waiting for a check](assets/screenshot-landing.png)

By the end you have a small app you fully understand: a server, a bit of code that runs inside the throwaway box, one call to Claude, and a single web page. Plain Node, no framework, no build step.

## How it works

There are two computers in this, and keeping them apart is the entire point.

The first one is the **home base**. It stays running, it serves the web page, and it holds my Claude key. It runs the show, but it never once opens the suspicious link itself.

The second one is the **throwaway box**. It gets created fresh for a single check and destroyed right after. It has no keys and nothing valuable in it, and it is the only thing that actually touches the link. If the link turns out to be dangerous, the worst it can do is take over an empty computer that gets deleted a few seconds later.

The throwaway box sends what it found back to home base over the internet, and to make sure random strangers cannot fake those reports, each check comes with a one-time password that only that box gets. Once the report is in, home base shuts the box down and confirms it is really gone. Then it hands everything to Claude for the verdict.

```
  You ── paste a link ──▶  Home base (always on)
                            · holds the Claude key
                            · runs the web page, gives the verdict
                            · never opens the link itself
                                   │
                                   │ create / destroy
                                   ▼
                           Throwaway box (fresh each time, empty)
                            · no keys, can reach anywhere
                            · opens the link, looks around, screenshots
                                   │
                                   │ reports back (one-time password)
                                   ▼
                           Home base ──▶ Claude ──▶ verdict on your screen
```

## What you'll need

- An OpenComputer account and its key, to create and destroy the cloud boxes.
- A Claude (Anthropic) key, for the verdict.
- Node and three packages: the OpenComputer and Anthropic SDKs, plus one small networking helper.

Both keys go in a `.env` file that the setup script reads. The Claude key gets locked away so the box can never actually read it, which is the first thing I set up.

## 1. Lock the key away and start the always-on box

Home base holds the Claude key, so the first job is to make sure the key is locked away instead of just sitting in the box where any code could read it.

OpenComputer does this with a vault you attach to the box. A guard sits between the box and the internet. When the box makes a request, the guard swaps the real key in, but only for requests going to Claude's address. Inside the box, the key is just a meaningless placeholder. The setup script creates the vault, drops the key in scoped to Claude's address only, and lists the handful of internet addresses the box is even allowed to reach:

```js
// scripts/bootstrap.mjs
const EGRESS = [
  "api.anthropic.com",
  "registry.npmjs.org",
  "*.npmjs.org",
  "nodejs.org",
  "*.nodejs.org",
];

// 1. Secret store: sealed ANTHROPIC_API_KEY + egress allowlist.
const stores = await SecretStore.list();
let store = stores.find((s) => s.name === STORE);
if (!store) store = await SecretStore.create({ name: STORE, egressAllowlist: EGRESS });
else await SecretStore.update(store.id, { egressAllowlist: EGRESS });
await SecretStore.setSecret(store.id, "ANTHROPIC_API_KEY", anthropicKey, {
  allowedHosts: ["api.anthropic.com"],
});
```

Then it starts the box. The one setting that matters here is the timeout of zero, which tells OpenComputer to keep this box running instead of cleaning it up like a throwaway. Notice the Claude key is not in the list of environment values I pass in; it arrives locked from the vault. Only the OpenComputer key is passed in plainly, because that one is mine, used to create my own boxes:

```js
// scripts/bootstrap.mjs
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
```

To prove the key really is locked, the script reads it back from inside the box and prints the first few characters:

```js
// scripts/bootstrap.mjs
const sealed = await sb.exec.run(`echo "$ANTHROPIC_API_KEY" | head -c 14`, { timeout: 20 });
console.log("ANTHROPIC_API_KEY in VM starts with:", sealed.stdout.trim(), "(sealed placeholder, not the real key)");
```

What prints back is a placeholder that looks nothing like the real key. So even code running inside home base, including anything the model might run, cannot read it.

## 2. Send only Claude's traffic through the guard

This step is a little strange, and it is the one thing I would not have guessed on my own.

The box reaches the internet through that guard, which only lets through addresses I allowed. So the obvious worry is: can home base even reach OpenComputer to create more boxes, if I never put OpenComputer on the allowed list? It can, and the reason is that Node's built-in way of making web requests quietly ignores the guard. Requests that create and destroy boxes skip it entirely, go straight out, and the allowed list never applies to them.

The catch is the exact mirror of that. My request to Claude also skips the guard by default, which means the useless placeholder key goes out instead of the real one, and Claude rejects it. So I have to do the opposite for that one request: force just the Claude traffic back through the guard, and leave everything else alone. This little helper does exactly that, and nothing else touches it:

```ts
// src/proxy.ts
const PROXY_CA = "/usr/local/share/ca-certificates/opensandbox-proxy.crt";

let agent: ProxyAgent | undefined;

function getAgent(): ProxyAgent | undefined {
  if (agent) return agent;
  const proxyUrl = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (!proxyUrl) return undefined;
  let ca: Buffer | undefined;
  try {
    ca = readFileSync(PROXY_CA);
  } catch {
    /* not inside a proxied sandbox */
  }
  agent = new ProxyAgent({
    uri: proxyUrl,
    requestTls: ca ? { ca } : undefined,
    proxyTls: ca ? { ca } : undefined,
  });
  return agent;
}

/** Falls back to global fetch outside the sandbox (local dev / Docker). */
export const proxiedFetch: typeof fetch = ((input: any, init: any) => {
  const a = getAgent();
  if (!a) return (globalThis.fetch as any)(input, init);
  return (undiciFetch as any)(input, { ...(init || {}), dispatcher: a });
}) as unknown as typeof fetch;
```

The tempting shortcut is to route everything through the guard in one line. Do that and you break the box-creating requests, which get blocked and fail. The fix is to be surgical: only Claude goes through the guard. I confirmed the split by hand from inside a box: a request to OpenComputer through the guard got blocked, while creating a box went straight through and worked. Get this wrong and you end up with a home base that runs fine but mysteriously cannot start a single throwaway box.

## 3. Spin up a throwaway box with nothing in it

Every check gets its own fresh box, and I create it with no vault attached. That one choice does two good things at once: the box has no keys in it, and it is allowed to reach anywhere on the internet, which it needs, since the whole job is to go visit some unknown address:

```ts
// src/detonator.ts
if (!sb) {
  sb = await Sandbox.create({
    timeout: config.detonationTimeoutSec,
    metadata: { role: "detonation", jobId: job.id },
  });
}
job.detonationSandboxId = sb.sandboxId;
store.event(job, "good", `Detonation box ${sb.sandboxId} booted — zero secrets, open egress`);
```

I give it a short timeout so that even if something goes wrong before I shut it down, it cleans itself up. Before I trusted any of this I did the dumb check first: I made one of these empty boxes and tried to reach a few random sites from inside it. It could. If it had come back blocked, the whole no-keys idea would have been dead, and I would rather find that out with a five-line test than three steps later.

One thing that bit me right away: the first time I tried to create a box from inside another box, it failed. My account only lets five boxes run at once, and between home base and some leftovers from an earlier project, I was already at the limit. There is no one-liner to list your running boxes, so I had to ask the API for them directly and shut the old ones down before the new one would start. Worth knowing if you are building something that spends a box on every request.

## 4. Look at the page from inside the throwaway box

The bit of code that runs inside the throwaway box has one job: open the link and write down everything worth knowing. I wrote it as a single file with no dependencies at all, so the box does not have to install anything and can get straight to work.

The most important choice in here is that I follow redirects myself instead of letting the request quietly do it. Scam links love to bounce you through a chain of redirects, and I want every hop and the real final address on record, not hidden:

```js
// src/detonate.mjs
resp = await fetch(url, {
  redirect: "manual",
  signal: ctrl.signal,
  headers: {
    "user-agent":
      "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36",
    accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  },
});
// ...
const loc = resp.headers.get("location");
if (resp.status >= 300 && resp.status < 400 && loc) {
  const next = new URL(loc, url).toString();
  redirects.push({ url, status: resp.status, location: next });
  url = next;
  continue;
}
```

Once it has the page, it turns the raw HTML into a short list of plain facts, because handing Claude a giant blob of HTML and hoping it spots the danger is a bad plan. The one signal I care about most: a form that asks for a password or a card number and sends it off to a different website than the one you are on. That is exactly what a credential-stealing page does:

```js
// src/detonate.mjs
const hasPassword = /type=["']?password/i.test(inner);
const hasCreditCard =
  /(card ?number|credit ?card|cardnumber|cc-number|ccnum|cvv|cvc|card-number)/i.test(innerLc) ||
  /autocomplete=["']?cc-number/i.test(inner);
const actionDomain = registrableDomain(safeHost(actionAbs));
const crossDomain = !!actionDomain && !!pageDomain && actionDomain !== pageDomain;
```

It also notes things like a famous brand name on a page whose web address has nothing to do with that brand, and a handful of address tricks scammers use. None of this is the decision. The box just gathers the facts; Claude decides what they add up to.

## 5. Send the findings home, then destroy the box

Now the throwaway box has to hand its findings to home base. Since that report comes in over the open internet, I do not want anyone to be able to fake one. So every check gets a one-time password, kept on home base and given only to that one box. The report door checks that password first and slams shut on anything without it:

```ts
// src/server.ts
const reportMatch = path.match(/^\/api\/report\/([\w-]+)$/);
if (req.method === "POST" && reportMatch) {
  const jobId = reportMatch[1];
  const auth = (req.headers["authorization"] || "").toString();
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!store.verifyToken(jobId, token)) {
    return json(res, 401, { error: "bad token" });
  }
  const body = await readBody(req);
  // ... parse and store the evidence
}
```

The box also prints its findings to its own log as a backup, so a check still finishes even if the report cannot get through for some reason.

Once the findings are in, there is no reason to keep the box alive, so I destroy it and then check that it is actually gone. That check matters, because shutting a box down does not make it vanish from the system. You can still ask about a dead box and get an answer, so I look at whether it says it is still running rather than just trust that my shutdown call came back:

```ts
// src/detonator.ts
store.event(job, "info", "Destroying the detonation sandbox…");
await sb.kill();
// Verify it is really gone.
const gone = await Sandbox.connect(sb.sandboxId).then(
  (s) => s.status !== "running",
  () => true,
);
job.detonationDestroyed = gone;
store.event(job, gone ? "good" : "warn", `Detonation box ${sb.sandboxId} destroyed${gone ? " (confirmed not running)" : ""}`);
```

There is also a safety net that shuts the box down no matter how the check ends, so a crash never leaves an orphan box running up my bill.

## 6. Ask Claude for the verdict

Now the facts become a verdict. I ask Claude to answer in a fixed shape instead of free text, so the reply always comes back as clean data I can drop straight into the page. The shape is simple: a label, a confidence number, a few plain-English reasons, and some yes/no flags:

```ts
// src/verdict.ts
const VERDICT_SCHEMA = {
  type: "object",
  properties: {
    verdict: {
      type: "string",
      enum: ["phishing", "suspicious", "legitimate"],
      description:
        "phishing = clearly built to steal credentials/money or impersonate a brand; suspicious = several red flags but not conclusive; legitimate = the real, expected site with no meaningful red flags.",
    },
    confidence: { type: "number", description: "0..1 confidence in the verdict label." },
    reasons: {
      type: "array",
      items: { type: "string" },
      description:
        "3-6 short, concrete, human-readable reasons grounded in the evidence (redirect chain, final domain, forms, brand mismatch, URL tricks). No markdown.",
    },
    // ... indicators object
  },
  required: ["verdict", "confidence", "reasons", "indicators"],
  additionalProperties: false,
} as const;
```

The part I spent the most time on is not code at all; it is telling Claude to be fair. The easy way to get this wrong is a tool that screams scam at every login page. A password box is normal. GitHub's own sign-in page has one. So the instructions spell out the honest version of each red flag, so a real login page on its real website comes back clean:

```ts
// src/verdict.ts
Be fair to legitimate sites: a real login page on the brand's OWN domain (e.g. github.com/login has a password
form on github.com) is NOT phishing — a password form alone is normal. Reserve "phishing" for genuine deception.
Ground every reason in the evidence provided. Never invent facts not present in the evidence.
```

I use Claude Sonnet for this. It is quick enough that the verdict is never the slow part, and it handles that fairness call well.

## 7. Screenshot the page you never opened

A screenshot is the part that makes it feel real: a clear picture of the scam page that never touched your machine. This was a bonus goal, and the snag showed up fast. A real browser runs fine inside the throwaway box, but installing one on every single check took almost a minute, which is way too slow for something you watch happen live.

So I install the browser once, save that box as a template, and start each throwaway box from the template instead. It boots in about ten seconds with the browser already there:

```ts
// src/detonator.ts
const checkpoint = config.detonationCheckpoint();
if (checkpoint) {
  try {
    sb = await Sandbox.createFromCheckpoint(checkpoint, {
      timeout: config.detonationTimeoutSec,
    });
  } catch (e) {
    console.warn(`[${job.id}] checkpoint boot failed, using bare box: ${(e as Error).message}`);
  }
}
```

The template is saved with no vault attached too, so boxes started from it are still empty and keyless like before. And the screenshot is entirely optional: if the template is missing, the box just skips the picture and you still get a full verdict, no errors.

## Try it on a real link

Run the setup script. It locks the key away, starts home base, installs the app, works out the box's public web address, wires up the screenshot template, and checks everything is healthy. It prints a URL. Open it.

One snag to save you my confusion: the call that gives you the box's public web address only works on the box object you get back when you first create it. If you reconnect to the box later and ask again, you get nothing back, which is how one of my runs ended up saving a broken address like `https:///`. The address follows a fixed pattern based on the box's ID, so if you have reconnected to a box, build the address from its ID yourself instead of asking.

To see both answers, try two links. A real sign-in page like github.com/login comes back safe: Claude sees the password box, notices it sends you to the same website you are already on, and does not flag it.

![A safe verdict for github.com/login: the card reads LEGITIMATE at 97 percent, with reasons noting the login form posts to the same domain and there are no URL tricks](assets/screenshot-legit.png)

For the scam side, do not go find a real phishing URL. I built a fake PayPal login as a safe stand-in, an "account has been limited" page with a password and card form that sends everything off to a look-alike address, and served it from its own throwaway box. That one comes back as a scam with high confidence, and the reasons call out the form and the mismatched address.

![A scam verdict for the fake PayPal page: the card reads PHISHING at 98 percent, with reasons about the cross-domain credential form, the look-alike domain, and the urgency wording](assets/screenshot-phishing.png)

Both runs show the same thing in the live feed: a box is created, the link is opened inside it, the findings come back, the box is destroyed and confirmed gone, and the verdict lands. That is the demo up top.

## What I'd do next

A few things I would fix before calling this real.

The report door is locked with a one-time password, but the front door where you paste a link is wide open. A public version needs rate limits and a login in front, so nobody runs up your bill spinning up boxes for fun.

You can only run so many boxes at once, and each check holds one for a few seconds. A busy version should wait its turn for a free slot instead of just failing.

The OpenComputer key still sits in plain sight inside home base, since it is mine and used for my own boxes. Locking it in the vault like the Claude key would be the next cleanup.

Right now the box reads the page's raw HTML, which misses scams that build their fake login with JavaScript after the page loads. Since the screenshot already runs a real browser, the better version reads the page out of that browser instead, so the box sees exactly what a victim would.

The scam-spotting rules in here are nothing special, and I would not defend them hard. The part I would reuse anywhere is the two-box split. The box that touches the dangerous thing and the box that holds my keys are different boxes, so nothing about staying safe depends on the sketchy page playing nice.

The pieces this is built on are all in the OpenComputer docs: [the boxes themselves](https://docs.opencomputer.dev/sandboxes/overview), [locking away secrets](https://docs.opencomputer.dev/sandboxes/secrets), [saving a box as a template](https://docs.opencomputer.dev/sandboxes/checkpoints), and [giving a box a public web address](https://docs.opencomputer.dev/sandboxes/preview-urls). If you want the bigger picture, they wrote up [how they run this at scale](https://opencomputer.dev/blog/scaling-one-vm-to-million-sandboxes).
