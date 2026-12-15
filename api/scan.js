// Vercel serverless function behind the isitleaking website.
// Same engine as the CLI. A full scan only runs after the visitor proves they
// own the site (a meta tag or a small text file with a token we give them),
// so the website can't be used to probe other people's apps.
import { createHmac } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { scan } from '../src/scan.js';
import { htmlReport, verdict } from '../src/report.js';
import { http, setUrlGuard } from '../src/util.js';

// The token doesn't need to be secret: it only proves you can put a file or tag
// on the site, which a stranger can't do for someone else's app.
const SALT = process.env.ISITLEAKING_SALT || 'isitleaking-v1';
const ALLOW_LOCAL = process.env.ALLOW_LOCAL === '1';

export const config = { maxDuration: 60 };

export function tokenFor(host) {
  return 'isl-' + createHmac('sha256', SALT).update('isitleaking:' + host.toLowerCase()).digest('hex').slice(0, 24);
}

function privateIp(ip) {
  if (isIP(ip) === 6) return /^(::1|fc|fd|fe80|::ffff:(127|10|192\.168|169\.254))/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

// Every request the scanner makes (pages, chunks, the Supabase API it finds, redirects)
// must go to a public address, so the site can't be used to reach internal networks.
if (!ALLOW_LOCAL) setUrlGuard(async (url) => {
  const { hostname, protocol } = new URL(url);
  if (!['http:', 'https:'].includes(protocol)) throw new Error('blocked protocol');
  const h = hostname.replace(/^\[|\]$/g, '');
  const ips = isIP(h) ? [{ address: h }] : await lookup(h, { all: true });
  if (ips.some((i) => privateIp(i.address))) throw new Error('blocked private address');
});

async function checkTarget(raw) {
  let u;
  try { u = new URL(/^https?:\/\//.test(raw) ? raw : 'https://' + raw); } catch { throw new Error('That doesn\'t look like a web address.'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only http(s) addresses can be scanned.');
  if (!ALLOW_LOCAL) {
    if (u.protocol !== 'https:') throw new Error('Use the https:// address of your live app.');
    const ips = await lookup(u.hostname, { all: true }).catch(() => []);
    if (!ips.length) throw new Error(`Couldn't find ${u.hostname}. Is the address right?`);
    if (ips.some((i) => privateIp(i.address))) throw new Error('Private and local addresses can\'t be scanned from the website. Use the command-line version instead.');
  }
  u.hash = '';
  return u;
}

async function verified(u, token) {
  const page = await http(u.href, { timeout: 10000 });
  const meta = new RegExp(`<meta[^>]+name=["']isitleaking-verify["'][^>]+content=["']${token}["']|<meta[^>]+content=["']${token}["'][^>]+name=["']isitleaking-verify["']`, 'i');
  if (page.text && meta.test(page.text)) return 'meta tag';
  for (const p of ['/isitleaking.txt', '/.well-known/isitleaking.txt']) {
    const r = await http(new URL(p, u).href, { timeout: 8000 });
    if (r.ok && r.text.length < 2000 && r.text.includes(token)) return p;
  }
  return null;
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  let s = ''; for await (const c of req) s += c;
  try { return JSON.parse(s || '{}'); } catch { return {}; }
}

export default async function handler(req, res) {
  const send = (code, obj) => { res.statusCode = code; res.setHeader('content-type', 'application/json'); res.setHeader('cache-control', 'no-store'); res.end(JSON.stringify(obj)); };
  if (req.method !== 'POST') return send(405, { error: 'POST only' });
  const body = await readBody(req);
  let u;
  try { u = await checkTarget(String(body.url || '').trim()); } catch (e) { return send(400, { error: e.message }); }
  const token = tokenFor(u.host);

  if (body.action === 'token') return send(200, { host: u.host, url: u.href, token });

  if (body.action === 'scan') {
    const how = await verified(u, token);
    if (!how) return send(403, { error: `We couldn't find your verification token on ${u.host}. Add the meta tag (or the isitleaking.txt file), publish your app, wait a minute, then try again.`, token });
    try {
      const res2 = await scan(u.href, { probeWrites: !!body.probeWrites }, () => {});
      const { fixes, ...plain } = res2;
      return send(200, {
        verifiedBy: how,
        verdict: verdict(res2.findings),
        counts: ['critical', 'high', 'medium', 'low', 'info'].reduce((o, s) => ({ ...o, [s]: res2.findings.filter((f) => f.severity === s).length }), {}),
        testUsers: plain.testUsers || [],
        html: htmlReport(res2, fixes),
        sql: fixes.sql,
        prompt: fixes.prompt,
      });
    } catch (e) {
      return send(502, { error: `Scan failed: ${e.message}` });
    }
  }
  return send(400, { error: 'Unknown action' });
}
