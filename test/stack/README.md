# End-to-end test stack (real Supabase components, no Docker)

Runs the real Postgres + PostgREST + Supabase Auth (GoTrue) binaries, with a tiny
gateway (`gateway.js`) standing in for Kong and the storage API, and serves the
leaky demo app on :5173.

1. Postgres 16 with roles `anon`, `authenticated`, `service_role`, `authenticator`, `supabase_auth_admin`
2. Supabase Auth: https://github.com/supabase/auth/releases (`auth migrate && auth serve`, `GOTRUE_MAILER_AUTOCONFIRM=true`)
3. PostgREST: https://github.com/PostgREST/postgrest/releases (`db-schemas = "public,storage"`)
4. `psql -f storage.sql` then `psql -f ../../demo/setup-leaky.sql`
5. `JWT_SECRET=... node gateway.js`
6. `node ../../bin/isitleaking.js http://localhost:5173 --yes --probe-writes`
   → expect LEAKING (4 critical, 1 high). Run the generated `fix.sql`, scan again
   → only the fake OpenAI key remains (it lives in the frontend file, not the database).
