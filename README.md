<h1 align="center">isitleaking</h1>
<p align="center"><b>Is your vibe-coded app leaking user data or API keys?</b><br>Find out in 30 seconds and get the exact fix. Free and open source.</p>
<p align="center"><a href="https://www.npmjs.com/package/isitleaking"><img src="https://img.shields.io/npm/v/isitleaking?color=ff4545" alt="npm"></a> <img src="https://img.shields.io/badge/license-MIT-2bd576" alt="MIT"> <img src="https://img.shields.io/badge/dependencies-0-6aa8ff" alt="zero dependencies"></p>

```bash
npx isitleaking https://your-app.lovable.app
```

Or use the website: paste your link, prove it's yours, get the report (see [Website](#the-website)).

![Before and after: LEAKING turns into NO LEAKS FOUND after running the generated fix](docs/images/before-after.png)

Built for apps made with **Lovable, Bolt, v0, Replit, Cursor or Claude Code** on top of **Supabase or Firebase**.

---

## How it works

![How it works: your app URL is read like a browser, tested as a stranger and as a second user, then you get a verdict and the fix](docs/images/how-it-works.png)

1. **Reads your site like a visitor's browser.** Every JavaScript file it ships (and public source maps) is scanned for secret keys: OpenAI, Anthropic, OpenRouter, Groq, xAI, Replicate, Stripe live keys, the Supabase `service_role` / `sb_secret_` key, GitHub, AWS, SendGrid, Resend, Twilio, Slack/Discord webhooks, database URLs with passwords, private keys, and any `VITE_` / `NEXT_PUBLIC_` variable that looks like a real secret.
2. **Tests every Supabase table and storage bucket as a stranger**, using only the public key that's already in your site's code.
3. **Tests again as a brand-new logged-in user** who owns nothing. This catches the leak most tools miss: Row Level Security is *on*, but the policy says "any logged-in user can read every row". That's how private messages and passport details leaked from real apps.
4. Also checks **Firebase** (open Realtime Database, readable Firestore collections) and **downloadable `.env` / `.git` files**.
5. **Writes the fix**: SQL for Supabase, and a prompt to paste into your AI builder.

## What you see

**In the terminal**: a verdict, then what every table shows to a stranger and to another logged-in user:

![Terminal output: LEAKING, 4 critical, 1 high, with a table of rows visible per table](docs/images/terminal-before.png)

**In the report** (`isitleaking-report/report.html`): each problem with redacted proof and a copy-paste fix:

![A finding card: any logged-in user can read other users' messages, with redacted evidence and the SQL fix](docs/images/finding-card.png)

**After you run the fix** and scan again:

![Terminal output after the fix: NO LEAKS FOUND](docs/images/terminal-after.png)

You also get:
- `fix.sql`: per-table Row Level Security. It removes the loose policies (policies are OR-ed, so adding a strict one isn't enough) and adds "users only see their own rows". Message-style tables let both sender and receiver read.
- `fix-prompt.md`: a plain-English prompt for Lovable / Bolt / Cursor / Claude.
- `report.json`: for CI. The exit code is `1` when anything critical or high is found.

All data values are redacted (`pr•••@example.com`), so reports are safe to share or show on camera.

## The website

Same engine, no terminal needed. Paste your link, add a one-line tag to prove the app is yours, and get the full report with the fixes.

![The isitleaking website: paste your app link](docs/images/website.png)

![Step 2: prove you own the app with a meta tag, a Lovable prompt or a file](docs/images/website-verify.png)

![The report shown on the website, with Download fix.sql and Copy fix prompt buttons](docs/images/website-result.png)

Why the ownership step: a website that scanned any link would be a free tool for attacking other people's apps. Your browser makes a random secret; you publish only its fingerprint as a meta tag or `isitleaking.txt`; the scan needs the secret itself. So only you can scan your app, even while the tag is still up. It takes 30 seconds (in Lovable or Bolt, just paste the prompt we give you), and you can remove it after.

Every request the website makes is checked at connect time and refused if it points to a private or internal address.

**Limit:** the database tests cover Supabase and Firebase. If your app uses its own server (Express, FastAPI, Render…), the report says so instead of showing a plain green result.

Run it yourself: `ALLOW_LOCAL=1 node test/serve-web.js`, or deploy to Vercel for free (`api/scan.js` + `public/index.html`, no settings needed).

## Options (command line)

```
--yes                 I confirm I own this app
--login email:pass    Test as this existing user (repeatable)
--no-signup           Never create a test user
--probe-writes        Also test if other people's rows can be edited (writes a value back unchanged)
--tables a,b,c        Extra table names to test
--supabase-url URL --anon-key KEY   Skip auto-detection
--out DIR             Output folder (default ./isitleaking-report)
--json                JSON output
```

## What it will NOT do

- It never deletes anything, never calls your database functions, and never prints real data values.
- It can't see bugs in your own server code (for example an API route that uses the service key and trusts an id from the URL). A clean report means "nothing obvious from the outside", not "secure".
- **Only scan apps you own** or have written permission to test.

## Try it on the demo app

`demo/` is **Wanderly**, a deliberately leaky travel-buddy app with the 4 most common mistakes (RLS off, "any logged-in user" policy, a listable storage bucket, an AI key in frontend code). Set it up on a free Supabase project in 10 minutes: see [demo/README.md](demo/README.md).

## Tested

- Against a real Supabase stack (Postgres 16 + PostgREST + Supabase Auth) running the demo: **4 critical + 1 high before, clean after the generated fix**, and the rightful user can still read and write their own profile and messages while other users are blocked.
- **Zero false positives** across 6,192 JavaScript files from React, Firebase, supabase-js, Stripe, OpenAI, three.js, Chart.js and lodash.
- `node test/run.js` for the unit tests; `test/stack/README.md` for the end-to-end setup.

## Free forever

isitleaking is free and open source (MIT). No account, no paywall, no tracking. The command-line version runs on your machine, and your data never leaves it. The website doesn't store anything.

Zero dependencies. Node 18+.
