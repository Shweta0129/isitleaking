// Turn findings into copy-paste fixes: one SQL file for the database,
// and one plain-English prompt to paste into Lovable / Bolt / Cursor / Claude.

const q = (s) => '"' + String(s).replace(/"/g, '""') + '"';
const lit = (s) => "'" + String(s).replace(/'/g, "''") + "'";

// Columns that name each side of a conversation or deal, e.g. sender_id + receiver_id.
const partyCols = (cols) => (cols || []).filter((c) => /^(sender|receiver|recipient|from_user|to_user|buyer|seller|participant)(_id)?$/i.test(c));

function rlsSql(table, owner, cols) {
  const T = `public.${q(table)}`;
  const lines = [
    `-- ── ${table} ${'─'.repeat(Math.max(3, 60 - table.length))}`,
    `alter table ${T} enable row level security;`,
    ``,
    `-- Policies are OR-ed together, so one loose policy (like "using (true)") beats every strict one.`,
    `-- This removes ALL existing policies on ${table}. Review them first with:`,
    `--   select policyname, cmd, roles, qual from pg_policies where tablename = ${lit(table)};`,
    `do $$ declare p record; begin`,
    `  for p in select policyname from pg_policies where schemaname = 'public' and tablename = ${lit(table)} loop`,
    `    execute format('drop policy %I on public.%I', p.policyname, ${lit(table)});`,
    `  end loop;`,
    `end $$;`,
    ``,
  ];
  if (owner) {
    const own = `(select auth.uid())::text = ${q(owner)}::text`;
    // Messages-style tables: both sides of the conversation may read, only the sender writes.
    const parties = partyCols(cols);
    const readers = parties.length > 1 ? parties.map((c) => `(select auth.uid())::text = ${q(c)}::text`).join(' or ') : own;
    lines.push(
      `-- Each user can only see and change their own rows (${parties.length > 1 ? parties.join(' / ') : owner} = their user id).`,
      `create policy "Users read own ${table}"   on ${T} for select to authenticated using (${readers});`,
      `create policy "Users insert own ${table}" on ${T} for insert to authenticated with check (${own});`,
      `create policy "Users update own ${table}" on ${T} for update to authenticated using (${own}) with check (${own});`,
      `create policy "Users delete own ${table}" on ${T} for delete to authenticated using (${own});`,
    );
  } else {
    lines.push(
      `-- We could not find a column that says who owns each row, so this locks the table`,
      `-- (no browser access at all). Then pick ONE of these and uncomment it:`,
      `-- a) Truly public, read-only data (product list, blog posts):`,
      `--    create policy "Anyone can read ${table}" on ${T} for select to anon, authenticated using (true);`,
      `-- b) Add an owner column, then let users see only their rows:`,
      `--    alter table ${T} add column user_id uuid references auth.users default auth.uid();`,
      `--    create policy "Users read own ${table}" on ${T} for select to authenticated using ((select auth.uid()) = user_id);`,
    );
  }
  return lines.join('\n');
}

function bucketSql(b) {
  return [
    `-- ── storage bucket "${b}" ${'─'.repeat(Math.max(3, 45 - b.length))}`,
    `-- Stop anyone from listing the bucket. If the files are private, also make the bucket private:`,
    `update storage.buckets set public = false where id = ${lit(b)};`,
    `-- Remove the loose read policies that mention this bucket (review first:`,
    `--   select policyname, cmd, roles, qual from pg_policies where schemaname = 'storage' and tablename = 'objects';)`,
    `do $$ declare p record; begin`,
    `  for p in select policyname from pg_policies where schemaname = 'storage' and tablename = 'objects'`,
    `           and cmd in ('SELECT', 'ALL') and qual like ${lit('%' + b + '%')} loop`,
    `    execute format('drop policy %I on storage.objects', p.policyname);`,
    `  end loop;`,
    `end $$;`,
    `-- Users can only read files in their own folder (upload files to "<user id>/<file name>"):`,
    `create policy "Users read own files in ${b}" on storage.objects for select to authenticated`,
    `  using (bucket_id = ${lit(b)} and (storage.foldername(name))[1] = (select auth.uid())::text);`,
  ].join('\n');
}

export function buildFixes(findings, ctx) {
  const sql = [];
  const steps = [];
  const prompt = [];
  const doneTables = new Set();

  for (const f of findings) {
    const fx = f.fix || {};
    if (fx.kind === 'rls' && !doneTables.has(fx.table)) {
      doneTables.add(fx.table);
      sql.push(rlsSql(fx.table, fx.owner, fx.cols));
      const parties = partyCols(fx.cols);
      const shared = parties.length > 1; // both sides may read, only the owner writes (same rule as rlsSql)
      f.fixText = fx.owner
        ? `Run the SQL for "${fx.table}" in Supabase → SQL Editor. It turns on Row Level Security and replaces loose policies with "users only see their own rows" (matching ${shared ? parties.join(' or ') : fx.owner} to the logged-in user).`
        : `Run the SQL for "${fx.table}" in Supabase → SQL Editor. It locks the table, then you choose: public read-only, or per-user rows.`;
      f.fixCode = sql[sql.length - 1];
      prompt.push(fx.owner
        ? `- Table "${fx.table}": enable Row Level Security and replace all existing policies so ${shared ? `a user can only select rows where ${parties.map((c) => `${c} = auth.uid()`).join(' or ')}, and can only insert/update/delete rows where ${fx.owner} = auth.uid()` : `a user can only select/insert/update/delete rows where ${fx.owner} = auth.uid()`}. Do not use "using (true)" or "auth.role() = 'authenticated'" for this table.`
        : `- Table "${fx.table}": enable Row Level Security and remove any policy that allows everyone. Tell me which rows each user should be allowed to see before adding new policies.`);
    } else if (fx.kind === 'bucket') {
      sql.push(bucketSql(fx.bucket));
      f.fixText = `Make the "${fx.bucket}" bucket private and only let users read files in their own folder.`;
      f.fixCode = sql[sql.length - 1];
      prompt.push(`- Storage bucket "${fx.bucket}": make it private, remove any policy that lets anyone list or read all files, store uploads under "<user id>/..." and only allow users to read their own folder. Use signed URLs to share files.`);
    } else if (fx.kind === 'secret') {
      const r = fx.rule;
      f.fixText = `1) Rotate it NOW: ${r.rotate || 'generate a new key in that service'} (deleting it from code is not enough, it is already public). 2) Move the call that uses it to the server: a Supabase Edge Function, a Next.js API route or a serverless function, and keep the key in server-side secrets.`;
      prompt.push(`- The ${r.name} is exposed in frontend code. Move every call that uses it into a Supabase Edge Function (or server API route), read the key from server-side secrets/env (never VITE_ / NEXT_PUBLIC_ / REACT_APP_ variables), and have the frontend call that function instead. I am rotating the key myself.`);
    } else if (fx.kind === 'exposed') {
      f.fixText = `Delete ${fx.path} from your deployed files (add it to .gitignore / .vercelignore), redeploy, then rotate every secret that was in it.`;
      prompt.push(`- ${fx.path} is publicly downloadable from the live site. Make sure it is never deployed (ignore files / build output) and confirm it returns 404.`);
    } else if (fx.kind === 'rpc') {
      f.fixText = 'For each function: if it is SECURITY DEFINER, make sure it checks auth.uid() and only touches that user\'s data, or switch it to SECURITY INVOKER. Revoke EXECUTE from anon on functions that are not meant for logged-out visitors.';
      f.fixCode = fx.rpcs.map((r) => `-- revoke execute on function public.${r} from anon;   -- if logged-out users should not call it`).join('\n');
    } else if (fx.kind === 'firebase-rtdb') {
      f.fixText = 'In Firebase console → Realtime Database → Rules, replace ".read": true with per-user rules.';
      f.fixCode = `{\n  "rules": {\n    "users": {\n      "$uid": {\n        ".read": "auth != null && auth.uid === $uid",\n        ".write": "auth != null && auth.uid === $uid"\n      }\n    }\n  }\n}`;
      prompt.push('- Firebase Realtime Database rules allow public reads. Change them so each user can only read/write their own data under users/$uid.');
    } else if (fx.kind === 'firestore') {
      f.fixText = `In Firebase console → Firestore → Rules, only let users read their own documents in "${fx.collection}".`;
      f.fixCode = `match /${fx.collection}/{docId} {\n  allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;\n}`;
      prompt.push(`- Firestore collection "${fx.collection}" is readable without login. Update security rules so only the owner (resource.data.userId == request.auth.uid) can read/write.`);
    } else if (fx.kind === 'api') {
      f.fixText = fx.text;
      prompt.push(fx.prompt);
    } else if (fx.kind === 'note') {
      f.fixText = fx.text;
    } else if (fx.kind === 'sourcemap') {
      f.fixText = fx.text;
    }
  }

  const header = [
    `-- isitleaking fix script for ${ctx.target}`,
    `-- Generated ${new Date().toISOString()}`,
    `-- Run in Supabase → SQL Editor. Read each block first: it changes who can see your data.`,
    `-- Test afterwards by running isitleaking again, and by using your app while logged in.`,
    '',
  ].join('\n');

  const promptText = prompt.length ? [
    `My app (${ctx.target}) failed a security check. Fix these issues without changing how the app looks or works for the rightful user:`,
    '',
    ...prompt,
    '',
    'After the changes, list every Row Level Security policy and storage policy you created or removed, and every place a secret key is now read from.',
  ].join('\n') : '';

  return { sql: sql.length ? header + sql.join('\n\n') + '\n' : '', prompt: promptText };
}
