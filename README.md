# isitleaking

**Is your vibe-coded app leaking user data or API keys? Find out in 30 seconds, and get the exact fix.**

```bash
npx isitleaking https://your-app.lovable.app
```

Built for apps made with Lovable, Bolt, v0, Replit, Cursor or Claude Code on top of Supabase or Firebase.

## What it does

1. **Loads your site like a visitor's browser** and reads every JavaScript file it ships (and public source maps).
2. **Finds secret keys** that should never be in the browser: OpenAI, Anthropic, OpenRouter, Groq, xAI, Replicate, Stripe live keys, Supabase `service_role` / `sb_secret_`, GitHub, AWS, SendGrid, Resend, Twilio, Slack/Discord webhooks, database URLs with passwords, private keys, and any `VITE_` / `NEXT_PUBLIC_` variable that looks like a real secret.
3. **Finds your Supabase project** and tests every table and storage bucket **twice**:
   - as a **stranger** with no login, and
   - as a **brand-new logged-in user** who owns nothing (it signs up a throwaway test account if your app allows instant sign-up, or uses `--login`).

   The second test is the one most scanners skip. It catches the most common real leak: Row Level Security is *on*, but the policy says "any logged-in user can read every row". Supabase's Security Advisor and most URL scanners see RLS enabled and move on.
4. Optional `--probe-writes`: checks whether someone can **edit rows they don't own** (it writes a row's own value back, so nothing changes).
5. **Firebase**: open Realtime Database, Firestore collections readable without login.
6. **Downloadable secret files**: `.env`, `.git`, SQL dumps.
7. **Writes the fix**:
   - `fix.sql`: per-table Row Level Security that removes the loose policies (policies are OR-ed, so adding a strict one isn't enough) and adds "users only see their own rows". Message-style tables let both sender and receiver read.
   - `fix-prompt.md`: a plain-English prompt to paste into Lovable / Bolt / Cursor / Claude.
   - `report.html`: a shareable report. All data values are redacted (`pr•••@example.com`).

Exit code is `1` when anything critical or high is found, so it works in CI.

## Options

```
--yes                 I confirm I own this app
--login email:pass    Test as this existing user (repeatable)
--no-signup           Never create a test user
--probe-writes        Also test if other people's rows can be edited (no-op write)
--tables a,b,c        Extra table names to test
--supabase-url URL --anon-key KEY   Skip auto-detection
--out DIR             Output folder (default ./isitleaking-report)
--json                JSON output
```

## What it will NOT do

- It never deletes anything, never calls your database functions, and never prints real data values.
- It can't see bugs in your own server code (e.g. an API route that uses the service key and trusts an id from the URL). A clean report means "nothing obvious from the outside", not "secure".
- **Only scan apps you own** or have written permission to test.

## Tested against

A real Supabase stack (Postgres 16 + PostgREST + Supabase Auth) running the deliberately leaky `demo/` app:
before → 4 critical + 1 high; after running the generated `fix.sql` → database clean, and the rightful user can still read/write their own profile and messages while other users are blocked. Zero false positives across 6,192 JavaScript files from React, Firebase, Supabase-js, Stripe, OpenAI, three.js, Chart.js and lodash. See `test/`.

## Free forever

isitleaking is free and open source (MIT). No account, no paywall, no tracking: it runs on your machine and your data never leaves it.

Zero dependencies. Node 18+.
