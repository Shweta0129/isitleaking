# Wanderly: the deliberately leaky demo app

A tiny "find a travel buddy" app with the 4 mistakes AI app builders make most:

| Mistake | Where |
|---|---|
| RLS off: anyone can read names, emails, phones, passport numbers | `profiles` |
| RLS on, but "any logged-in user" can read everyone's DMs | `messages` |
| Storage bucket anyone can list | `passport-scans` |
| Paid AI key in frontend code (fake key) | `config.js` |

`trips` (per-user) and `destinations` (public content) are set up correctly, for contrast.

## Set it up (10 minutes, free)

1. Create a **new, empty** Supabase project. Run `setup-leaky.sql` in the SQL Editor.
2. Storage → `passport-scans` → upload 2–3 dummy images into a folder (any name).
3. Authentication → Sign In / Providers → Email: turn **off** "Confirm email" (that's the Lovable default for quick testing, and it lets the scanner create its test user).
4. In `config.js`, paste your Project URL and anon/publishable key.
5. Deploy the `demo/` folder anywhere static (Netlify Drop, Vercel, Cloudflare Pages, GitHub Pages).
6. `npx isitleaking https://your-demo-url --yes --probe-writes` → **LEAKING**
7. Run the generated `isitleaking-report/fix.sql` in the SQL Editor, scan again → database findings gone.
   The OpenAI key finding stays until you remove it from `config.js` (that's the "rotate + move to server" step).

All data in the SQL is fake.
