// Fetch the app the same way a visitor's browser does and collect every
// JavaScript file it ships. Lovable, Bolt, v0 and most AI builders ship
// a static bundle, so everything the browser can see, we can see.

import { http } from './util.js';

const MAX_FILES = 120;
const MAX_BYTES = 25 * 1024 * 1024;

function sameSite(u, base) {
  try { return new URL(u).host === new URL(base).host; } catch { return false; }
}

function extractFromHtml(html, pageUrl) {
  const scripts = new Set();
  const inline = [];
  const srcRe = /<script\b[^>]*\bsrc\s*=\s*["']([^"']+)["'][^>]*>/gi;
  const linkRe = /<link\b[^>]*\brel\s*=\s*["'](?:modulepreload|preload|prefetch)["'][^>]*>/gi;
  const inlineRe = /<script\b(?![^>]*\bsrc=)[^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = srcRe.exec(html))) scripts.add(new URL(m[1], pageUrl).href);
  while ((m = linkRe.exec(html))) {
    const href = /href\s*=\s*["']([^"']+)["']/i.exec(m[0]);
    if (href && /\.m?js(\?|$)/.test(href[1])) scripts.add(new URL(href[1], pageUrl).href);
  }
  while ((m = inlineRe.exec(html))) if (m[1].trim()) inline.push(m[1]);
  return { scripts: [...scripts], inline };
}

// Find other chunks a JS file pulls in (Vite / webpack / Next.js chunk names).
function chunkRefs(js, fileUrl, base) {
  const out = new Set();
  const re = /["'`]((?:\.{1,2}\/|\/)?[\w\-./@~]*?[\w\-]+\.m?js)["'`]/g;
  let m;
  while ((m = re.exec(js))) {
    const ref = m[1];
    if (ref.length > 200 || ref.includes('node_modules')) continue;
    let abs;
    try {
      // Bare "assets/x.js" in Vite is relative to the site root; "./x.js" to the current file.
      abs = ref.startsWith('.') ? new URL(ref, fileUrl).href : new URL(ref.startsWith('/') ? ref : '/' + ref, base).href;
    } catch { continue; }
    if (sameSite(abs, base)) out.add(abs);
  }
  // Next.js: static/chunks/… paths
  const nre = /(?:static\/chunks\/[\w\-./]+\.js)/g;
  while ((m = nre.exec(js))) out.add(new URL('/_next/' + m[0], base).href);
  return [...out];
}

export async function crawl(startUrl, log = () => {}) {
  const page = await http(startUrl);
  if (!page.ok && !page.text) throw new Error(`Could not load ${startUrl} (${page.status || page.error})`);
  const base = page.url || startUrl;
  const { scripts, inline } = extractFromHtml(page.text, base);
  const files = [{ url: base, kind: 'html', body: page.text }];
  inline.forEach((body, i) => files.push({ url: `${base}#inline-script-${i + 1}`, kind: 'inline', body }));

  const queue = [...scripts];
  const seen = new Set(queue);
  let bytes = page.text.length;
  const sourceMaps = [];

  while (queue.length && files.length < MAX_FILES && bytes < MAX_BYTES) {
    const batch = queue.splice(0, 6);
    const results = await Promise.all(batch.map((u) => http(u)));
    for (let i = 0; i < batch.length; i++) {
      const r = results[i];
      if (!r.ok || !r.text || /^\s*</.test(r.text)) continue; // skip 404s and SPA html fallbacks
      bytes += r.text.length;
      files.push({ url: batch[i], kind: 'js', body: r.text });
      log(`  fetched ${batch[i].replace(base, '/').replace(/\/\//, '/')} (${Math.round(r.text.length / 1024)} KB)`);
      const sm = /\/\/[#@]\s*sourceMappingURL=([^\s'"]+)\s*$/m.exec(r.text);
      if (sm && !sm[1].startsWith('data:')) sourceMaps.push(new URL(sm[1], batch[i]).href);
      else if (sameSite(batch[i], base)) sourceMaps.push(batch[i] + '.map');
      for (const c of chunkRefs(r.text, batch[i], base)) {
        if (!seen.has(c)) { seen.add(c); queue.push(c); }
      }
    }
  }

  // Source maps: if public, the app's whole original source code is readable,
  // and it's scanned too (comments and dead code often hold keys).
  const exposedMaps = [];
  for (const smUrl of [...new Set(sourceMaps)].slice(0, 30)) {
    const r = await http(smUrl);
    if (r.ok && r.json && Array.isArray(r.json.sources)) {
      exposedMaps.push(smUrl);
      (r.json.sourcesContent || []).forEach((src, i) => {
        const name = r.json.sources[i] || '';
        if (src && !name.includes('node_modules')) files.push({ url: `${smUrl} → ${name}`, kind: 'sourcemap', body: src });
      });
    }
  }
  return { base, files, exposedMaps, html: page.text, headers: page.headers };
}
