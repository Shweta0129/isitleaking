// Small shared helpers. Zero dependencies on purpose: `npx isitleaking` should just work.

export const UA = 'isitleaking/0.1 (self-check security scanner; https://github.com/Shweta0129/isitleaking)';

// Optional guard (used by the hosted website): async (url) => throws if the URL must not be fetched.
let guard = null;
let fetchImpl = (...a) => fetch(...a);
export function setUrlGuard(fn) { guard = fn; }
// The website swaps in a fetch that checks the IP at connect time (no DNS-rebinding gap).
export function setFetch(fn) { fetchImpl = fn; }

export async function http(url, opts = {}) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), opts.timeout ?? 15000);
  try {
    let res, hops = 0;
    for (;;) {
      if (guard) await guard(url);
      res = await fetchImpl(url, {
        method: opts.method || 'GET',
        headers: { 'user-agent': UA, ...(opts.headers || {}) },
        body: opts.body,
        redirect: guard ? 'manual' : 'follow',
        signal: ctrl.signal,
      });
      const loc = res.headers.get('location');
      if (guard && res.status >= 300 && res.status < 400 && loc && hops++ < 5) { url = new URL(loc, url).href; continue; }
      break;
    }
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch {}
    return { ok: res.ok, status: res.status, headers: res.headers, text, json, url: res.url || url };
  } catch (e) {
    return { ok: false, status: 0, error: e.name === 'AbortError' ? 'timeout' : e.message, text: '', headers: new Headers() };
  } finally {
    clearTimeout(t);
  }
}

export function decodeJwt(token) {
  try {
    const [h, p] = token.split('.');
    const dec = (s) => JSON.parse(Buffer.from(s.replace(/-/g, '+').replace(/_/g, '/'), 'base64').toString('utf8'));
    return { header: dec(h), payload: dec(p) };
  } catch { return null; }
}

// Show enough of a secret to recognise it, never enough to use it.
export function maskSecret(s) {
  if (!s) return '';
  if (s.length <= 12) return s.slice(0, 3) + '…';
  return s.slice(0, 8) + '…' + s.slice(-4) + ` (${s.length} chars)`;
}

// Redact a data value so a report can be shown on camera / pasted in public.
export function redactValue(v) {
  if (v === null || v === undefined) return String(v);
  if (typeof v === 'number' || typeof v === 'boolean') return '•••';
  if (typeof v === 'object') return '{…}';
  const s = String(v);
  if (s.includes('@')) {
    const [u, d] = s.split('@');
    return (u.slice(0, 2) || '') + '•••@' + d;
  }
  if (s.length <= 3) return '•••';
  return s.slice(0, 2) + '•'.repeat(Math.min(8, s.length - 2));
}

export async function pool(items, n, fn) {
  const out = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function sortFindings(f) {
  return [...f].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}

// Columns that usually hold personal or sensitive data.
const SENSITIVE = /(e_?mail|phone|mobile|password|passwd|pass_hash|ssn|social_security|passport|national_id|aadhaar|pan_number|tax_id|dob|birth|address|street|zip|postcode|salary|iban|account_number|card|cvv|stripe|customer_id|token|secret|api_?key|ip_address|location|lat(itude)?$|lng|lon(gitude)?$|medical|diagnosis|health|message|content|body|note|private|first_name|last_name|full_name|surname)/i;
export function sensitiveColumns(cols) {
  return cols.filter((c) => SENSITIVE.test(c));
}

// Columns that usually say which user owns a row.
export const OWNER_COLS = ['user_id', 'owner_id', 'owner', 'created_by', 'author_id', 'profile_id', 'uid', 'userid', 'user', 'account_id', 'creator_id', 'member_id', 'customer_id', 'sender_id', 'from_user_id'];
export function ownerColumn(cols, table) {
  const lower = cols.map((c) => c.toLowerCase());
  for (const o of OWNER_COLS) { const i = lower.indexOf(o); if (i >= 0) return cols[i]; }
  // `profiles` / `users` tables are keyed by the auth user id itself.
  if (/^(profiles?|users?|accounts?|user_profiles|members?)$/i.test(table) && lower.includes('id')) return cols[lower.indexOf('id')];
  return null;
}
