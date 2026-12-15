// Apps that don't use Supabase/Firebase usually talk to their own server
// (FastAPI on Render, Express on Railway, a Next.js /api route…).
// We find that server in the JavaScript the site ships, list its endpoints
// (from a public OpenAPI file when there is one, else from the code), and
// call each one WITHOUT logging in, using GET only. A private endpoint
// should answer 401/403. One that hands out data to a stranger is a leak.

import { http, pool, sensitiveColumns } from './util.js';

const MAX_ENDPOINTS = 40;

// Hosts that show up in bundles but are never "your API".
const THIRD_PARTY = /(^|\.)(google|googleapis|gstatic|googletagmanager|google-analytics|doubleclick|facebook|fbcdn|twitter|x\.com|github|githubusercontent|w3\.org|reactjs|react\.dev|vuejs|svelte|nextjs|vercel\.com|vercel-insights|vercel-scripts|netlify\.com|npmjs|unpkg|jsdelivr|cdnjs|cloudflare|cloudflareinsights|sentry|sentry-cdn|segment|mixpanel|amplitude|hotjar|intercom|stripe|paypal|gravatar|youtube|vimeo|mozilla|mdn|apple|microsoft|live\.com|openai|anthropic|supabase|firebaseio|firebaseapp|fonts|schema\.org|example\.(com|org)|localhost|lovable|gpteng|bolt\.new|stackblitz|posthog|clerk|auth0|tailwindcss|radix-ui|shadcn|lucide|iconify|unsplash|pexels|cloudinary|wikipedia|creativecommons|json-schema|ietf|whatwg|ecma-international|nodejs|reactrouter|tanstack|zod|day\.js|momentjs|lodash|polyfill|feross|opencollective|stackoverflow|discord|linkedin|instagram|tiktok|pinterest|reddit|medium|notion|slack|zoom|calendly|mailchimp|typeform|hubspot|crisp|tawk|plausible|umami|clarity\.ms|bing|yandex|baidu|amazon\.com|cloudfront\.net|akamai|fastly)\b/i;
const API_HOST_HINT = /(api|backend|server|onrender\.com|railway\.app|fly\.dev|herokuapp\.com|up\.railway|koyeb|render\.com|deno\.dev|workers\.dev|azurewebsites|appspot|run\.app|ngrok|replit|repl\.co|pythonanywhere|glitch\.me|cyclic|amplifyapp|elasticbeanstalk|execute-api)/i;

const DOC_PATHS = ['/openapi.json', '/docs', '/redoc', '/swagger.json', '/swagger/v1/swagger.json', '/api-docs', '/api/docs', '/swagger-ui.html', '/api/openapi.json', '/v1/openapi.json'];

function hostOf(u) { try { return new URL(u).host; } catch { return ''; } }

// 1. Find candidate API base URLs in the shipped JavaScript.
export function detectApis(files, siteBase) {
  const siteHost = hostOf(siteBase);
  const bases = new Map(); // origin(+path prefix) -> hits
  const re = /["'`](https?:\/\/[a-z0-9.-]+\.[a-z]{2,}(?::\d+)?(?:\/[\w\-./]*)?)["'`$]/gi;
  for (const f of files) {
    if (f.kind === 'html') continue;
    let m;
    while ((m = re.exec(f.body))) {
      let u;
      try { u = new URL(m[1]); } catch { continue; }
      if (u.host === siteHost || THIRD_PARTY.test(u.hostname)) continue;
      if (/\.(js|css|png|jpe?g|svg|gif|webp|ico|woff2?|ttf|mp4|pdf|html?)$/i.test(u.pathname)) continue;
      const looksApi = API_HOST_HINT.test(u.hostname) || /^\/(api|v\d)(\/|$)/.test(u.pathname);
      if (!looksApi) continue;
      const prefix = u.pathname.replace(/\/+$/, '').match(/^\/(?:api(?:\/v\d+)?|v\d+)/)?.[0] || '';
      const key = u.origin + prefix;
      bases.set(key, (bases.get(key) || 0) + 1);
    }
  }
  // Same-origin API routes (Next.js /api/*, Express served with the site).
  const sameOrigin = files.some((f) => f.kind !== 'html' && /["'`]\/api\/[\w\-]/.test(f.body));
  if (sameOrigin) bases.set(new URL(siteBase).origin, (bases.get(new URL(siteBase).origin) || 0) + 1);
  return [...bases.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3).map(([b]) => b);
}

// 2. Endpoint paths referenced in code: "/documents", `${API}/chat/${id}`, "/api/users"…
export function pathsFromCode(files, apiBase, siteBase) {
  const out = new Set();
  const own = apiBase.startsWith(new URL(siteBase).origin);
  const re = /["'`](\/[a-z][\w\-]*(?:\/(?:[\w\-]+|\$\{[^}]{1,40}\}|:[a-z_]+))*\/?)["'`?]/gi;
  const tpl = /\$\{[^}]{1,40}\}(\/[a-z][\w\-]*(?:\/(?:[\w\-]+|\$\{[^}]{1,40}\}))*)/gi;
  for (const f of files) {
    if (f.kind === 'html') continue;
    for (const r of [re, tpl]) {
      let m;
      r.lastIndex = 0;
      while ((m = r.exec(f.body))) {
        let p = m[1].replace(/\/$/, '');
        if (p.length > 80 || /\.(js|css|png|jpe?g|svg|gif|webp|ico|woff2?|map|json|html?)$/i.test(p)) continue;
        if (own && !p.startsWith('/api/')) continue;
        if (/^\/(node_modules|static|assets|_next|src|public|images?|img|fonts?)\b/.test(p)) continue;
        out.add(p.replace(/\$\{[^}]+\}|:[a-z_]+/gi, '{id}'));
      }
    }
  }
  return [...out];
}

function classify(r) {
  if (r.status === 401 || r.status === 403) return 'locked';
  if (r.status === 404 || r.status === 405 || r.status === 422 || r.status === 400) return 'n/a';
  if (r.status >= 500) return 'error';
  if (r.status >= 200 && r.status < 300) return 'open';
  if (r.status >= 300 && r.status < 400) return 'redirect';
  return r.error ? 'unreachable' : 'n/a';
}

// What does an open endpoint actually hand out?
function describeJson(j) {
  const rows = Array.isArray(j) ? j : Array.isArray(j?.data) ? j.data : Array.isArray(j?.items) ? j.items : Array.isArray(j?.results) ? j.results : null;
  const sample = rows ? rows[0] : j;
  const keys = sample && typeof sample === 'object' ? Object.keys(sample) : [];
  return { count: rows ? rows.length : null, keys, sensitive: sensitiveColumns(keys) };
}

export async function scanApis(apis, files, siteBase, log = () => {}) {
  const findings = [];
  const apiResults = [];
  for (const base of apis) {
    log(`Found your server at ${base}. Checking its endpoints without logging in…`);
    // Wake it up (free Render/Railway servers sleep) and look for public docs.
    const docs = [];
    let spec = null;
    for (const p of DOC_PATHS) {
      const r = await http(base + p, { timeout: docs.length || spec ? 8000 : 25000 });
      if (!r.ok) continue;
      if (r.json && (r.json.openapi || r.json.swagger) && r.json.paths) { spec = spec || r.json; docs.push(p); }
      else if (/swagger-ui|redoc|openapi/i.test(r.text.slice(0, 5000))) docs.push(p);
    }

    let endpoints = [];
    if (spec) {
      for (const [p, ops] of Object.entries(spec.paths)) {
        for (const method of Object.keys(ops)) {
          if (!/^(get|post|put|patch|delete)$/i.test(method)) continue;
          const op = ops[method] || {};
          const needsAuth = !!(op.security?.length || (spec.security?.length && op.security === undefined));
          endpoints.push({ method: method.toUpperCase(), path: p.replace(/\{[^}]+\}/g, '{id}'), declaredAuth: needsAuth });
        }
      }
    } else {
      endpoints = pathsFromCode(files, base, siteBase).map((p) => ({ method: 'GET', path: p }));
    }
    // De-dupe and keep it bounded.
    const seen = new Set();
    endpoints = endpoints.filter((e) => { const k = e.method + e.path; if (seen.has(k)) return false; seen.add(k); return true; }).slice(0, MAX_ENDPOINTS);

    // Only GET is ever sent. Other methods are listed, not called.
    const results = await pool(endpoints, 6, async (e) => {
      if (e.method !== 'GET') return { ...e, result: 'not called', note: 'GET only, we never change data' };
      const url = base + e.path.replace(/\{id\}/g, '1');
      const r = await http(url, { timeout: 10000, headers: { accept: 'application/json' } });
      const result = classify(r);
      const out = { ...e, status: r.status, result };
      if (result === 'open' && r.json !== undefined) Object.assign(out, describeJson(r.json));
      return out;
    });

    // Paths guessed from code that the server doesn't know are just page routes: drop them.
    if (!spec) results.splice(0, results.length, ...results.filter((x) => x.result !== 'n/a'));
    const open = results.filter((x) => x.result === 'open' && x.sensitive?.length && (x.count != null || x.sensitive.some((k) => !/^(message|content|body|note|status)$/i.test(k))));
    for (const x of open) {
      findings.push({
        id: 'api-open', severity: /\{id\}/.test(x.path) || x.count > 1 ? 'high' : 'medium', category: 'Your server',
        title: `${x.method} ${x.path} gives personal data to anyone, no login needed`,
        detail: `A stranger can call this endpoint and get back ${x.count != null ? x.count + ' record(s) with ' : ''}fields like ${x.sensitive.slice(0, 5).join(', ')}.`,
        evidence: [`GET ${base}${x.path.replace(/\{id\}/g, '1')} → ${x.status} (no login)`, `fields: ${x.keys.slice(0, 10).join(', ')}`],
        fix: { kind: 'api', text: 'Require a logged-in user on this endpoint, and only return rows that belong to that user (filter by the user id from the session/token, never from the request).',
          prompt: `- My server endpoint ${x.method} ${x.path} (${base}) returns personal data without a login. Require authentication on it and only return records owned by the logged-in user (take the user id from the verified session/token, never from the URL or body).` },
      });
    }
    if (docs.length) {
      findings.push({
        id: 'api-docs', severity: 'low', category: 'Your server',
        title: 'Your API instruction pages are public',
        detail: `Anyone can read a full map of your server${spec ? ` (${Object.keys(spec.paths).length} routes)` : ''}. Not a leak by itself, but it shows an attacker exactly where to poke.`,
        evidence: docs.map((p) => base + p),
        fix: { kind: 'api', text: docs.includes('/docs') || docs.includes('/redoc')
          ? 'FastAPI: create the app with FastAPI(docs_url=None, redoc_url=None, openapi_url=None) in production. Express/others: remove the swagger route in production.'
          : 'Remove or password-protect the API docs route in production.',
          prompt: `- My server's API docs are public at ${docs.map((p) => base + p).join(', ')}. Turn them off in production (FastAPI: docs_url=None, redoc_url=None, openapi_url=None; Express: remove the swagger route).` },
      });
    }
    apiResults.push({ base, docs, fromSpec: !!spec, endpoints: results });
    log(`  ${results.filter((x) => x.result === 'locked').length} locked, ${results.filter((x) => x.result === 'open').length} open to strangers, ${results.length} checked`);
  }
  return { findings, apiResults };
}
