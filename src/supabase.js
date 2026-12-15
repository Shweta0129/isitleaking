// Supabase checks. We talk to the project exactly the way the app's own
// browser code does: with the public anon key, then as a freshly signed-up
// user. If a stranger (or any logged-in user) can see it, so can we.

import { http, decodeJwt, redactValue, sensitiveColumns, ownerColumn, pool } from './util.js';

const URL_RE = /https:\/\/([a-z0-9]{20})\.supabase\.(?:co|in)/g;
const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const PUB_RE = /\bsb_publishable_[A-Za-z0-9_\-]{20,}/g;
const CREATE_RE = /createClient\)?\(\s*["'`](https?:\/\/[^"'`]+)["'`]\s*,\s*["'`]([^"'`]+)["'`]/g;

export function detectSupabase(files) {
  const urls = new Set();
  const keys = [];
  const tables = new Set();
  const buckets = new Set();
  const rpcs = new Set();
  for (const f of files) {
    const b = f.body;
    let m;
    URL_RE.lastIndex = 0;
    while ((m = URL_RE.exec(b))) urls.add(m[0]);
    CREATE_RE.lastIndex = 0;
    while ((m = CREATE_RE.exec(b))) { urls.add(m[1].replace(/\/$/, '')); keys.push(m[2]); }
    JWT_RE.lastIndex = 0;
    while ((m = JWT_RE.exec(b))) {
      const d = decodeJwt(m[0]);
      if (d?.payload?.role === 'anon' && (d.payload.iss === 'supabase' || d.payload.ref || d.payload.iss?.includes('supabase'))) keys.push(m[0]);
    }
    PUB_RE.lastIndex = 0;
    while ((m = PUB_RE.exec(b))) keys.push(m[0]);
    // Table / bucket / function names used by the app.
    const fromRe = /(\bstorage\s*\.\s*)?\.?from\(\s*["'`]([A-Za-z_][\w-]{0,62})["'`]\s*\)/g;
    while ((m = fromRe.exec(b))) (m[1] ? buckets : tables).add(m[2]);
    const rpcRe = /\.rpc\(\s*["'`]([A-Za-z_]\w{0,62})["'`]/g;
    while ((m = rpcRe.exec(b))) rpcs.add(m[1]);
  }
  const anonKeys = [...new Set(keys)].filter((k) => {
    const d = decodeJwt(k);
    return k.startsWith('sb_publishable_') || d?.payload?.role === 'anon';
  });
  if (!anonKeys.length) return null;
  if (!urls.size) {
    // Self-hosted / custom domain: take the URL string closest to the key in the same file.
    for (const f of files) {
      const i = f.body.indexOf(anonKeys[0]);
      if (i < 0) continue;
      const win = f.body.slice(Math.max(0, i - 600), i + 600);
      const cands = [...win.matchAll(/["'`](https?:\/\/[^"'`\s]+?)\/?["'`]/g)].map((m) => m[1]).filter((u) => !/esm\.sh|unpkg|jsdelivr|googleapis|w3\.org|github/.test(u));
      if (cands.length) { urls.add(cands[cands.length - 1]); break; }
    }
  }
  if (!urls.size) return null;
  // Pair the URL with the key from the same project when possible.
  let url = [...urls][0];
  const key = anonKeys.find((k) => { const r = decodeJwt(k)?.payload?.ref; return r && url.includes(r); }) || anonKeys[0];
  const ref = decodeJwt(key)?.payload?.ref;
  if (ref) url = [...urls].find((u) => u.includes(ref)) || url;
  // `Array.from("x")` etc. would be noise; we confirm every name against the API anyway.
  return { url: url.replace(/\/$/, ''), anonKey: key, tables: [...tables], buckets: [...buckets], rpcs: [...rpcs] };
}

function headers(anonKey, token) {
  const h = { apikey: anonKey, accept: 'application/json' };
  if (token) h.authorization = `Bearer ${token}`;
  else if (anonKey.startsWith('eyJ')) h.authorization = `Bearer ${anonKey}`;
  return h;
}

async function discoverTables(sb, log) {
  // PostgREST's OpenAPI document lists every table the API exposes (when the project still serves it).
  const r = await http(`${sb.url}/rest/v1/`, { headers: { ...headers(sb.anonKey), accept: 'application/openapi+json' } });
  const found = {};
  if (r.ok && r.json?.definitions) {
    for (const [name, def] of Object.entries(r.json.definitions)) found[name] = Object.keys(def.properties || {});
    log(`  API schema is public: ${Object.keys(found).length} tables/views listed`);
  }
  const names = new Set([...Object.keys(found), ...sb.tables]);
  return { names: [...names], columns: found, schemaPublic: r.ok && !!r.json?.definitions, rpcPaths: r.json?.paths ? Object.keys(r.json.paths).filter((p) => p.startsWith('/rpc/')).map((p) => p.slice(5)) : [] };
}

// Read a table. Returns { status, total, rows, error }.
async function readTable(sb, table, token, extraQuery = '') {
  const r = await http(`${sb.url}/rest/v1/${encodeURIComponent(table)}?select=*&limit=5${extraQuery}`, {
    headers: { ...headers(sb.anonKey, token), prefer: 'count=exact' },
  });
  const range = r.headers.get('content-range'); // e.g. "0-4/1234" or "*/0"
  const total = range && range.includes('/') ? Number(range.split('/')[1]) : (Array.isArray(r.json) ? r.json.length : null);
  return { status: r.status, ok: r.ok && Array.isArray(r.json), total: Number.isFinite(total) ? total : null, rows: Array.isArray(r.json) ? r.json : [], error: r.json?.code || r.json?.message || r.error };
}

async function authSettings(sb) {
  const r = await http(`${sb.url}/auth/v1/settings`, { headers: headers(sb.anonKey) });
  return r.ok ? r.json : null;
}

async function signIn(sb, email, password) {
  const r = await http(`${sb.url}/auth/v1/token?grant_type=password`, {
    method: 'POST', headers: { ...headers(sb.anonKey), 'content-type': 'application/json' }, body: JSON.stringify({ email, password }),
  });
  if (r.ok && r.json?.access_token) return { token: r.json.access_token, uid: r.json.user?.id, email };
  throw new Error(`Sign-in failed for ${email}: ${r.json?.error_description || r.json?.msg || r.status}`);
}

async function signUpThrowaway(sb) {
  const email = `isitleaking.test.${Date.now().toString(36)}${Math.random().toString(36).slice(2, 6)}@example.com`;
  const password = 'Il!' + Math.random().toString(36).slice(2) + Math.random().toString(36).slice(2).toUpperCase();
  const r = await http(`${sb.url}/auth/v1/signup`, {
    method: 'POST', headers: { ...headers(sb.anonKey), 'content-type': 'application/json' }, body: JSON.stringify({ email, password }),
  });
  if (r.ok && r.json?.access_token) return { token: r.json.access_token, uid: r.json.user?.id, email, created: true };
  return null;
}

function sampleEvidence(rows, cols) {
  const show = (cols.length ? cols : Object.keys(rows[0] || {})).slice(0, 4);
  return rows.slice(0, 2).map((row) => show.map((c) => `${c}: ${redactValue(row[c])}`).join(' · '));
}

export async function scanSupabase(sb, opts, log) {
  const findings = [];
  const tableResults = [];
  log(`Supabase project: ${sb.url}`);
  const disc = await discoverTables(sb, log);
  if (disc.schemaPublic) {
    findings.push({
      id: 'supabase-schema-public', severity: 'low', category: 'Database',
      title: 'Your full database structure is public',
      detail: 'Anyone can download a list of every table and column your API exposes. Not a leak on its own, but it hands attackers a map.',
      evidence: [`${disc.names.length} tables/views listed at ${sb.url}/rest/v1/`],
      fix: { kind: 'note', text: 'Optional hardening: in Supabase → Settings → API, remove schemas you do not use from "Exposed schemas", and keep internal tables in a non-exposed schema.' },
    });
  }

  // --- Who are we testing as? ---
  const settings = await authSettings(sb);
  const signupOpen = settings && settings.disable_signup === false && settings.external?.email !== false;
  const autoConfirm = !!settings?.mailer_autoconfirm;
  const users = [];
  for (const cred of opts.logins || []) {
    try { users.push(await signIn(sb, cred.email, cred.password)); log(`  signed in as ${cred.email}`); }
    catch (e) { log(`  ! ${e.message}`); }
  }
  if (!opts.noSignup && users.length < 1 && signupOpen && autoConfirm) {
    const u = await signUpThrowaway(sb);
    if (u) { users.push(u); log(`  signed up a throwaway test user: ${u.email}`); }
  }
  const tester = users[0] || null;

  if (signupOpen && autoConfirm) {
    findings.push({
      id: 'supabase-open-signup', severity: 'info', category: 'Auth',
      title: 'Anyone can create an account instantly (no email confirmation)',
      detail: 'Fine for many apps, but it means "logged-in users only" is the same as "anyone on the internet". Any table that trusts every logged-in user is effectively public.',
      evidence: ['auth settings: signup enabled, email auto-confirm ON'],
      fix: { kind: 'note', text: 'If your app is invite-only, turn off sign-ups in Supabase → Authentication → Sign In / Providers. Otherwise turn on "Confirm email" and make sure every policy checks auth.uid(), not just "is logged in".' },
    });
  }

  // --- Tables ---
  const probe = await pool(disc.names, 4, async (table) => {
    const anon = await readTable(sb, table, null);
    if (anon.status === 404 || /PGRST205|42P01|PGRST200/.test(anon.error || '')) return null; // not a table
    const cols = disc.columns[table] || Object.keys(anon.rows[0] || {});
    const res = { table, anon, cols };
    if (tester) {
      res.auth = await readTable(sb, table, tester.token);
      const allCols = cols.length ? cols : Object.keys(res.auth.rows[0] || {});
      res.cols = allCols;
      const owner = ownerColumn(allCols, table);
      res.owner = owner;
      if (owner && res.auth.ok && res.auth.total) {
        res.others = await readTable(sb, table, tester.token, `&${encodeURIComponent(owner)}=neq.${tester.uid}`);
      }
    }
    return res;
  });

  for (const r of probe.filter(Boolean)) {
    const sens = sensitiveColumns(r.cols);
    const owner = r.owner ?? ownerColumn(r.cols, r.table);
    const row = { table: r.table, anon: r.anon.ok ? r.anon.total : 'blocked', auth: r.auth ? (r.auth.ok ? r.auth.total : 'blocked') : 'not tested', sensitive: sens, owner, authOthers: r.others?.ok ? r.others.total : null };
    tableResults.push(row);

    if (r.anon.ok && r.anon.total > 0 && !sens.length && !owner) {
      // Probably meant to be public (product list, blog posts). Mention it, don't cry wolf.
      findings.push({
        id: 'supabase-table-public-content', severity: 'low', category: 'Database', table: r.table,
        title: `"${r.table}" is public (${r.anon.total.toLocaleString()} rows). Fine if that's on purpose`,
        detail: `Anyone can read this table without logging in. It has no personal-looking columns, so it is probably public content. If it isn't, lock it.`,
        evidence: [`GET ${sb.url}/rest/v1/${r.table} → ${r.anon.total} rows`, `columns: ${r.cols.slice(0, 10).join(', ')}`],
        fix: { kind: 'note', text: `If "${r.table}" should be public, make sure only SELECT is allowed for anon (no insert/update/delete policies for anon). If it should be private, run: alter table public."${r.table}" enable row level security; and drop its permissive policies.` },
      });
    } else if (r.anon.ok && r.anon.total > 0) {
      findings.push({
        id: 'supabase-table-public-read', severity: sens.length ? 'critical' : 'high', category: 'Database', table: r.table,
        title: `Anyone on the internet can read "${r.table}" (${r.anon.total.toLocaleString()} rows)`,
        detail: `No login needed: this table answers anyone who has your public anon key, and that key is in your website's code. ${sens.length ? `It includes sensitive-looking columns: ${sens.join(', ')}.` : `It holds per-user rows (${owner}).`}`,
        evidence: [`GET ${sb.url}/rest/v1/${r.table} → ${r.anon.total} rows`, ...sampleEvidence(r.anon.rows, sens)],
        fix: { kind: 'rls', table: r.table, owner, cols: r.cols },
      });
    } else if (r.others?.ok && r.others.total > 0) {
      findings.push({
        id: 'supabase-table-cross-user-read', severity: sens.length ? 'critical' : 'high', category: 'Database', table: r.table,
        title: `Any logged-in user can read other users' "${r.table}" (${r.others.total.toLocaleString()} rows)`,
        detail: `A brand-new account that owns nothing could read ${r.others.total} rows belonging to other people. Your policy checks that someone is logged in, not that the row is theirs.${signupOpen && autoConfirm ? ' Since anyone can sign up instantly, this is effectively public.' : ''} This is the bug most scanners miss, because Row Level Security is "on".`,
        evidence: [`signed in as fresh user ${tester.email}`, `GET /rest/v1/${r.table}?${owner}=neq.<my id> → ${r.others.total} rows`, ...sampleEvidence(r.others.rows, sens)],
        fix: { kind: 'rls', table: r.table, owner, cols: r.cols },
      });
    } else if (r.auth?.ok && r.auth.total > 0 && !owner && sens.length) {
      findings.push({
        id: 'supabase-table-auth-read', severity: 'medium', category: 'Database', table: r.table,
        title: `Every logged-in user can read all of "${r.table}" (${r.auth.total} rows)`,
        detail: `We couldn't tell which column links rows to a user, so check this by hand: should every user see all of these rows? It has sensitive-looking columns: ${sens.join(', ')}.`,
        evidence: [`signed in as fresh user ${tester.email}`, ...sampleEvidence(r.auth.rows, sens)],
        fix: { kind: 'rls', table: r.table, owner: null, cols: r.cols },
      });
    }
  }

  // --- Opt-in: can a stranger / other user EDIT rows? (no-op write: sets a column to the value it already has) ---
  if (opts.probeWrites) {
    for (const r of probe.filter(Boolean)) {
      const as = r.anon.ok && r.anon.rows.length ? { rows: r.anon.rows, token: null, who: 'anyone (no login)' }
        : r.others?.ok && r.others.rows.length ? { rows: r.others.rows, token: tester.token, who: 'any logged-in user' } : null;
      if (!as) continue;
      const row = as.rows[0];
      if (row.id === undefined) continue;
      const col = Object.keys(row).find((c) => c !== 'id' && typeof row[c] === 'string') || Object.keys(row).find((c) => c !== 'id');
      if (!col) continue;
      const w = await http(`${sb.url}/rest/v1/${encodeURIComponent(r.table)}?id=eq.${encodeURIComponent(row.id)}`, {
        method: 'PATCH',
        headers: { ...headers(sb.anonKey, as.token), 'content-type': 'application/json', prefer: 'return=representation' },
        body: JSON.stringify({ [col]: row[col] }),
      });
      if (w.ok && Array.isArray(w.json) && w.json.length) {
        findings.push({
          id: 'supabase-table-write', severity: 'critical', category: 'Database', table: r.table,
          title: `${as.who[0].toUpperCase() + as.who.slice(1)} can EDIT other people's rows in "${r.table}"`,
          detail: 'We changed a row you do not own (we wrote back the exact value it already had, so nothing changed). An attacker could rewrite prices, roles, messages or make themselves admin.',
          evidence: [`PATCH /rest/v1/${r.table}?id=eq.${row.id} {${col}: <same value>} → 200, 1 row updated`],
          fix: { kind: 'rls', table: r.table, owner: r.owner ?? ownerColumn(r.cols, r.table), cols: r.cols },
        });
      }
    }
  }

  // --- Storage buckets ---
  let buckets = new Set(sb.buckets);
  const bl = await http(`${sb.url}/storage/v1/bucket`, { headers: headers(sb.anonKey) });
  if (bl.ok && Array.isArray(bl.json)) bl.json.forEach((b) => buckets.add(b.id || b.name));
  for (const b of buckets) {
    for (const who of [{ token: null, label: 'anyone' }, ...(tester ? [{ token: tester.token, label: 'any logged-in user' }] : [])]) {
      const r = await http(`${sb.url}/storage/v1/object/list/${encodeURIComponent(b)}`, {
        method: 'POST', headers: { ...headers(sb.anonKey, who.token), 'content-type': 'application/json' },
        body: JSON.stringify({ prefix: '', limit: 100, offset: 0 }),
      });
      if (r.ok && Array.isArray(r.json) && r.json.length) {
        findings.push({
          id: 'supabase-bucket-list', severity: /avatar|public|logo|image|asset/i.test(b) ? 'medium' : 'high', category: 'Storage', bucket: b,
          title: `${who.label[0].toUpperCase() + who.label.slice(1)} can list every file in storage bucket "${b}"`,
          detail: `File names often contain user ids, emails or document types, and listing lets someone download files they were never sent a link to.${/id|passport|doc|invoice|receipt|private|upload/i.test(b) ? ' The bucket name suggests private documents.' : ''}`,
          evidence: [`POST /storage/v1/object/list/${b} → ${r.json.length}${r.json.length === 100 ? '+' : ''} entries`, ...r.json.slice(0, 3).map((o) => '• ' + String(o.name).split('/').map((part, i, a) => (i === a.length - 1 && part.includes('.') ? redactValue(part.replace(/\.[^.]+$/, '')) + part.slice(part.lastIndexOf('.')) : redactValue(part))).join('/'))],
          fix: { kind: 'bucket', bucket: b },
        });
        break;
      }
    }
  }

  // --- Database functions callable from the browser (listed, never executed) ---
  const EXT_FN = /^(gen_|pgp_|armor$|dearmor$|crypt$|digest$|hmac$|encrypt|decrypt|uuid_|gin_|gtrgm|g?tsvector|similarity|word_similarity|strict_word|show_|set_limit|http|pg_|citext|hstore|unaccent|postgis|st_|vector_|halfvec|sparsevec|l2_|cosine_|inner_product|ivfflat|hnsw)/i;
  const rpcs = [...new Set([...sb.rpcs, ...disc.rpcPaths.filter((f) => !EXT_FN.test(f))])];
  if (rpcs.length) {
    findings.push({
      id: 'supabase-rpc', severity: 'info', category: 'Database',
      title: `${rpcs.length} database function${rpcs.length > 1 ? 's are' : ' is'} callable from the browser`,
      detail: 'Functions marked SECURITY DEFINER skip Row Level Security. Each one must check auth.uid() itself. We list them but never call them.',
      evidence: rpcs.slice(0, 12).map((f) => `• ${f}()`),
      fix: { kind: 'rpc', rpcs },
    });
  }

  return { findings, tableResults, tester, users, settings: { signupOpen, autoConfirm }, tablesChecked: probe.filter(Boolean).length };
}
