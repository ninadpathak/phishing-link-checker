# Phishing Link Checker

> Open a suspicious link inside a disposable cloud computer, not on your own machine, and get a verdict on whether it is a scam.

Paste a link. A throwaway computer in the cloud opens it for you, follows the redirects, reads the page, takes a screenshot, and reports back. Then that computer is destroyed and Claude decides whether the link is phishing, suspicious, or safe. You watch the whole thing happen live, and the link never touches your machine or the machine holding your keys.

![The link checker running: the pipeline lights up, a disposable box is created and destroyed, and the verdict comes back with reasons and a screenshot of the page](assets/demo.gif)

![A scam verdict for a fake PayPal page: PHISHING at 98 percent, with reasons about the cross-domain credential form and the look-alike domain](assets/screenshot-phishing.png)

## How it works

Two cloud computers, kept apart on purpose.

- **Home base** stays running. It serves the web page, holds the Claude key (locked in a vault so the box itself cannot read it), and runs the show. It never opens the suspicious link.
- **A throwaway box** is created fresh for each check and destroyed right after. It has no keys and nothing valuable in it, and it is the only thing that touches the link. If the link is dangerous, the worst it can do is take over an empty computer that gets deleted seconds later.

The throwaway box reports its findings back to home base over a one-time password, so nobody can fake a report. Home base then hands the findings to Claude for the verdict.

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

The full walkthrough, with the reasoning behind each piece, is in [ARTICLE.md](ARTICLE.md).

## Quick start

You need an [OpenComputer](https://opencomputer.dev) account and key, an Anthropic (Claude) key, and Node.

```sh
cp .env.example .env      # fill in your two keys
npm install
npm run deploy            # locks the key away, starts home base, prints a URL
```

Open the URL it prints and paste a link. That is the whole app.

To try the scam side without touching a real phishing URL, spin up the built-in safe test page (a fake PayPal login served from its own throwaway box) and check the link it prints:

```sh
npm run bait             # prints a URL for a harmless fake-login test page
npm run bait -- kill     # tears it down when you are done
```

The screenshot feature installs a browser inside each throwaway box, which is slow to do on every check. To make it fast, build a reusable template once and the app will boot from it:

```sh
node --env-file=.env scripts/build-detonation-checkpoint.mjs
```

If you skip that step, checks still work and simply come back without a screenshot.

## Scripts

| Command | What it does |
| --- | --- |
| `npm run deploy` | Lock the key away, start the always-on home base, print its URL. |
| `npm run redeploy` | Push code changes to the running home base. |
| `npm run bait` | Stand up a harmless fake-login page for testing (`-- kill` to remove). |
| `node --env-file=.env scripts/build-detonation-checkpoint.mjs` | Build the browser template so screenshots are fast. |

## Project layout

| Path | What |
| --- | --- |
| `src/server.ts` | Home base: serves the page, runs checks, receives reports. |
| `src/detonator.ts` | Creates a throwaway box per check, runs the collector, destroys the box. |
| `src/detonate.mjs` | The collector that runs inside the throwaway box: opens the link, reads the page, screenshots it. |
| `src/verdict.ts` | The single Claude call that turns the findings into a verdict. |
| `src/proxy.ts` | Sends only the Claude request through the vault guard, nothing else. |
| `src/store.ts` | In-memory job history, mirrored to disk so a restart keeps it. |
| `public/index.html` | The whole front end, in one self-contained file. |
| `scripts/` | Setup, redeploy, the test page, and the browser-template builder. |

## A note on the fake login page

`scripts/bait.mjs` serves a fake PayPal login. It exists only as a safe, self-hosted test target for the detector, so you can see a real scam verdict without pointing the tool at someone's actual phishing site. Do not use it against real people. Never test this tool against live phishing URLs.

Your keys are never printed, committed, or handed to the boxes in the clear. The Claude key is sealed in an OpenComputer vault and swapped in by a guard only for requests to Claude; inside the box it is a meaningless placeholder.

## Built on OpenComputer

- [Sandboxes](https://docs.opencomputer.dev/sandboxes/overview) (the cloud boxes)
- [Secret stores](https://docs.opencomputer.dev/sandboxes/secrets) (locking away the key)
- [Checkpoints](https://docs.opencomputer.dev/sandboxes/checkpoints) (the browser template)
- [Preview URLs](https://docs.opencomputer.dev/sandboxes/preview-urls) (each box's public web address)

## License

MIT
