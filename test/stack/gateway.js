// Local stand-in for Supabase's API gateway (Kong): routes /rest/v1 → PostgREST,
// /auth/v1 → GoTrue (Supabase Auth), /storage/v1 → storage.objects via PostgREST.
// Also serves the demo app. Used only for testing isitleaking end to end.
import http from 'node:http';
import { createHmac } from 'node:crypto';
import { readFileSync, existsSync } from 'node:fs';
import { join, extname } from 'node:path';

const SECRET = process.env.JWT_SECRET;
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
export function sign(payload) {
  const h = b64({ alg: 'HS256', typ: 'JWT' }), p = b64(payload);
  return `${h}.${p}.${createHmac('sha256', SECRET).update(`${h}.${p}`).digest('base64url')}`;
}
const ANON = sign({ iss: 'supabase-demo', ref: 'localdemo', role: 'anon', iat: 1700000000, exp: 2000000000 });
const SERVICE = sign({ iss: 'supabase-demo', ref: 'localdemo', role: 'service_role', iat: 1700000000, exp: 2000000000 });

function forward(req, res, port, path, extraHeaders = {}, bodyOverride) {
  const headers = { ...req.headers, ...extraHeaders }; delete headers.host; if (bodyOverride) { delete headers['content-length']; delete headers['content-type']; }
  const up = http.request({ host: '127.0.0.1', port, path, method: bodyOverride ? 'GET' : req.method, headers }, (u) => {
    res.writeHead(u.statusCode, { ...u.headers, 'access-control-allow-origin': '*', 'access-control-expose-headers': 'content-range' }); u.pipe(res);
  });
  up.on('error', (e) => { res.writeHead(502); res.end(String(e)); });
  if (bodyOverride) up.end(); else req.pipe(up);
}

const api = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') { res.writeHead(204, { 'access-control-allow-origin': '*', 'access-control-allow-headers': '*', 'access-control-allow-methods': '*' }); return res.end(); }
  const key = req.headers.apikey || new URL(req.url, 'http://x').searchParams.get('apikey');
  if (key !== ANON && key !== SERVICE) { res.writeHead(401, { 'content-type': 'application/json' }); return res.end('{"message":"Invalid API key"}'); }
  const auth = req.headers.authorization || `Bearer ${key}`;
  const u = new URL(req.url, 'http://x');
  if (u.pathname.startsWith('/rest/v1')) return forward(req, res, 3001, req.url.replace('/rest/v1', '') || '/', { authorization: auth });
  if (u.pathname.startsWith('/auth/v1')) return forward(req, res, 9999, req.url.replace('/auth/v1', ''));
  if (u.pathname === '/storage/v1/bucket') return forward(req, res, 3001, '/buckets?select=id,name,public', { authorization: auth, 'accept-profile': 'storage' }, true);
  const m = /^\/storage\/v1\/object\/list\/([^/]+)$/.exec(u.pathname);
  if (m && req.method === 'POST') {
    let body = ''; for await (const c of req) body += c;
    const { prefix = '', limit = 100 } = JSON.parse(body || '{}');
    return forward(req, res, 3001, `/objects?select=name,id,created_at&bucket_id=eq.${m[1]}&name=like.${encodeURIComponent(prefix)}*&limit=${limit}`, { authorization: auth, 'accept-profile': 'storage' }, true);
  }
  res.writeHead(404); res.end('{}');
});

const DEMO = new URL('../../demo/', import.meta.url).pathname;
const site = http.createServer((req, res) => {
  let p = new URL(req.url, 'http://x').pathname; if (p === '/') p = '/index.html';
  const f = join(DEMO, p);
  if (!f.startsWith(DEMO) || !existsSync(f)) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(readFileSync(join(DEMO, 'index.html'))); } // SPA fallback like Netlify/Vercel
  let body = readFileSync(f);
  if (p === '/config.js') body = body.toString().replace('__ANON_KEY__', ANON);
  res.writeHead(200, { 'content-type': { '.js': 'text/javascript', '.html': 'text/html', '.sql': 'text/plain' }[extname(f)] || 'text/plain' }); res.end(body);
});

api.listen(54321, () => console.log('api on :54321'));
site.listen(5173, () => console.log('demo app on :5173'));
console.log('ANON=' + ANON); console.log('SERVICE=' + SERVICE);
