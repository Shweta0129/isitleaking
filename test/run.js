// Offline unit tests: node test/run.js
// End-to-end tests against a real Supabase stack: see test/stack/README.md
import assert from 'node:assert/strict';
import { scanSecrets } from '../src/secrets.js';
import { detectSupabase } from '../src/supabase.js';
import { buildFixes } from '../src/fixes.js';
import { redactValue, ownerColumn, sensitiveColumns } from '../src/util.js';

let pass = 0;
const t = (name, fn) => { try { fn(); pass++; console.log('✓', name); } catch (e) { console.error('✗', name, '\n ', e.message); process.exitCode = 1; } };
const jwt = (p) => 'eyJhbGciOiJIUzI1NiJ9.' + Buffer.from(JSON.stringify(p)).toString('base64url') + '.c2lnbmF0dXJlc2lnbmF0dXJl';

t('catches real key formats', () => {
  const body = `x="sk-proj-${'Ab3'.repeat(20)}";y="${"sk_" + "live_51HxYzAbCdEfGhIjKlMnOpQr"}";z="${"AK" + "IAIOSFODNN7ABCDEFG"}";w="${jwt({ role: 'service_role', iss: 'supabase', ref: 'abc' })}"`;
  const ids = scanSecrets([{ url: 'a.js', body }]).map((f) => f.id);
  for (const id of ['secret-openai', 'secret-stripe-live', 'secret-aws', 'secret-supabase-service-role']) assert.ok(ids.includes(id), id);
});
t('ignores anon keys, placeholders and error-code strings', () => {
  const body = `a="${jwt({ role: 'anon', iss: 'supabase', ref: 'abc' })}";b="sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";WEAK_PASSWORD:"auth/weak-password-too-short";VITE_SUPABASE_ANON_KEY:"abc123abc123abc123abc123"`;
  assert.equal(scanSecrets([{ url: 'a.js', body }]).length, 0);
});
t('flags secret env vars shipped with a public prefix', () => {
  const f = scanSecrets([{ url: 'a.js', body: 'NEXT_PUBLIC_GEMINI_API_KEY:"Gq7xP2mN9vL4kR8sT1wY6zC3bF5hJ0dK"' }]);
  assert.equal(f[0]?.id, 'secret-env-var');
});
t('finds Supabase URL, anon key, tables and buckets in a minified bundle', () => {
  const key = jwt({ role: 'anon', iss: 'supabase', ref: 'abcdefghijklmnopqrst' });
  const sb = detectSupabase([{ url: 'b.js', body: `const s="https://abcdefghijklmnopqrst.supabase.co",k="${key}";e.from("profiles").select();e.storage.from("avatars").upload();e.rpc("get_stats")` }]);
  assert.equal(sb.url, 'https://abcdefghijklmnopqrst.supabase.co');
  assert.deepEqual([sb.tables, sb.buckets, sb.rpcs], [['profiles'], ['avatars'], ['get_stats']]);
});
t('owner column detection', () => {
  assert.equal(ownerColumn(['id', 'user_id', 'title'], 'notes'), 'user_id');
  assert.equal(ownerColumn(['id', 'full_name'], 'profiles'), 'id');
  assert.equal(ownerColumn(['id', 'name'], 'products'), null);
  assert.deepEqual(sensitiveColumns(['id', 'email', 'passport_number', 'title']), ['email', 'passport_number']);
});
t('fix SQL: per-user policies, both sides of a conversation can read', () => {
  const { sql, prompt } = buildFixes([{ fix: { kind: 'rls', table: 'messages', owner: 'sender_id', cols: ['id', 'sender_id', 'receiver_id', 'body'] } }], { target: 'x' });
  assert.match(sql, /for select to authenticated using \(\(select auth\.uid\(\)\)::text = "sender_id"::text or \(select auth\.uid\(\)\)::text = "receiver_id"::text\)/);
  assert.match(sql, /for insert to authenticated with check \(\(select auth\.uid\(\)\)::text = "sender_id"::text\)/);
  assert.match(sql, /drop policy/);
  assert.match(prompt, /select rows where sender_id = auth\.uid\(\) or receiver_id = auth\.uid\(\), and can only insert\/update\/delete rows where sender_id = auth\.uid\(\)/);
});
t('fix prompt: single-owner tables keep the one-owner rule', () => {
  const { prompt } = buildFixes([{ fix: { kind: 'rls', table: 'profiles', owner: 'id', cols: ['id', 'email'] } }], { target: 'x' });
  assert.match(prompt, /select\/insert\/update\/delete rows where id = auth\.uid\(\)/);
});
t('redaction never reveals full values', () => {
  assert.equal(redactValue('priya.nair@example.com'), 'pr•••@example.com');
  assert.equal(redactValue('Z1234567'), 'Z1••••••');
});
console.log(`\n${pass} passed`);
