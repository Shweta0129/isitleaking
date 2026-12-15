// Vercel serverless function behind the isitleaking website.
// Same engine as the CLI. A full scan only runs after the visitor proves they
// own the site (a meta tag or a small text file with a token we give them),
// so the website can't be used to probe other people's apps.
import { createHash } from 'node:crypto';
import https from 'node:https';
import httpMod from 'node:http';
import dns from 'node:dns';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { scan } from '../src/scan.js';
import { htmlReport, verdict } from '../src/report.js';
import { http, setUrlGuard, setFetch } from '../src/util.js';

const ALLOW_LOCAL = process.env.ALLOW_LOCAL === '1';
export const config = { maxDuration: 60 };

// Ownership proof: the visitor's browser makes a random secret and keeps it.
// The site owner publishes only its hash (in a meta tag or isitleaking.txt).
// A scan needs the secret itself, so a tag left on a site can't be reused by anyone else.
export function tokenFor(host, secret) {
  return 'isl-' + createHash('sha256').update(`isitleaking:${host.toLowerCase()}:${secret}`).digest('hex').slice(0, 32);
}

function privateIp(ip) {
  if (isIP(ip) === 6) {
    const v = ip.toLowerCase();
    if (v === '::' || v === '::1' || /^(fc|fd|fe[89ab]|ff|64:ff9b|2001:db8|100::)/.test(v)) return true;
    const m = /^::ffff:(?:0:)?([\d.]+)$/.exec(v); return m ? privateIp(m[1]) : false;
  }
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127);
}

// Every request the scanner makes (pages, chunks, the Supabase API it finds, redirects)
// must go to a public address. The IP is checked at connect time, so a hostname that
// resolves to a public IP first and a private one later (DNS rebinding) can't slip through.
function safeLookup(host, opts, cb) {
  dns.lookup(host, { ...opts, all: true }, (err, addrs) => {
    if (err) return cb(err);
    const bad = addrs.find((a) => privateIp(a.address));
    if (bad) return cb(new Error('blocked private address'));
    return opts.all ? cb(null, addrs) : cb(null, addrs[0].address, addrs[0].family);
  });
}
function safeFetch(url, o = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (!['http:', 'https:'].includes(u.protocol)) return reject(new Error('blocked protocol'));
    if (isIP(u.hostname.replace(/^\[|\]$/g, '')) && privateIp(u.hostname.replace(/^\[|\]$/g, ''))) return reject(new Error('blocked private address'));
    const req = (u.protocol === 'https:' ? https : httpMod).request(u, { method: o.method || 'GET', headers: o.headers, lookup: safeLookup, signal: o.signal }, (r) => {
      const chunks = []; let size = 0;
      r.on('data', (c) => { size += c.length; if (size > 8e6) { req.destroy(new Error('too large')); } else chunks.push(c); });
      r.on('end', () => {
        const buf = Buffer.concat(chunks);
        const h = new Headers(); for (const [k, v] of Object.entries(r.headers)) h.set(k, Array.isArray(v) ? v.join(', ') : String(v));
        resolve({ ok: r.statusCode >= 200 && r.statusCode < 300, status: r.statusCode, headers: h, url, text: async () => buf.toString('utf8') });
      });
      r.on('error', reject);
    });
    req.on('error', reject);
    if (o.body) req.write(o.body);
    req.end();
  });
}
if (!ALLOW_LOCAL) { setFetch(safeFetch); setUrlGuard(async () => {}); }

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
  const secret = String(body.secret || '');
  if (!/^[a-f0-9]{32,64}$/.test(secret)) return send(400, { error: 'Missing browser secret. Reload the page and try again.' });
  const token = tokenFor(u.host, secret);

  if (body.action === 'token') return send(200, { host: u.host, url: u.href, token });

  if (body.action === 'scan') {
    const how = await verified(u, token);
    if (!how) return send(403, { error: `We couldn't find your verification token on ${u.host}. Add the meta tag (or the isitleaking.txt file), publish your app, wait a minute, then try again.`, token });
    try {
      const res2 = await scan(u.href, { probeWrites: !!body.probeWrites }, () => {});
      const { fixes, ...plain } = res2;
      const backendTested = !!res2.backend;
      return send(200, {
        backendTested,
        verifiedBy: how,
        verdict: verdict(res2.findings, res2),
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
