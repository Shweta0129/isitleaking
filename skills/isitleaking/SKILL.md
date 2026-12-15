---
name: isitleaking
description: Check whether a Lovable/Bolt/Supabase/Firebase web app the user owns is leaking data or API keys, then apply the fixes. Use when the user asks if their app is secure, hackable, or leaking.
---

1. Confirm the user owns the app URL. Never scan anything else.
2. Run `npx isitleaking <url> --yes --probe-writes --out isitleaking-report`.
3. Summarise the verdict and each critical/high finding in plain words.
4. If the project's code is open in this session:
   - For leaked secrets: move the call to a server function (Supabase Edge Function or API route), read the key from server env, remove it from frontend env vars (VITE_/NEXT_PUBLIC_/REACT_APP_). Tell the user to rotate the key at the link in the report.
   - For database findings: show `isitleaking-report/fix.sql`, explain what it changes, and only run it (or turn it into a migration) after the user agrees.
5. Re-run the scan and show the before/after.
