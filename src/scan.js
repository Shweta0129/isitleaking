import { crawl } from './crawl.js';
import { scanSecrets } from './secrets.js';
import { detectSupabase, scanSupabase } from './supabase.js';
import { detectFirebase, scanFirebase } from './firebase.js';
import { scanExposedFiles } from './exposed.js';
import { buildFixes } from './fixes.js';

export async function scan(target, opts = {}, log = () => {}) {
  const startedAt = Date.now();
  const res = { target, startedAt, findings: [], tableResults: [], filesScanned: 0 };

  log(`Loading ${target} like a visitor's browser would…`);
  const site = await crawl(target, opts.verbose ? log : () => {});
  res.filesScanned = site.files.filter((f) => f.kind !== 'html').length;
  log(`Scanned ${res.filesScanned} JavaScript files${site.exposedMaps.length ? ` (+ ${site.exposedMaps.length} public source maps)` : ''}`);

  const fb = detectFirebase(site.files);
  log('Looking for secret keys…');
  res.findings.push(...scanSecrets(site.files, fb.apiKeys));

  if (site.exposedMaps.length) {
    res.findings.push({
      id: 'source-maps', severity: 'low', category: 'Exposed file',
      title: 'Your original source code is public (source maps)',
      detail: 'Source maps let anyone read your un-minified code, comments included. Not a leak by itself, but it makes every other bug easier to find. (We scanned them for secrets too.)',
      evidence: site.exposedMaps.slice(0, 3),
      fix: { kind: 'sourcemap', text: 'Turn off production source maps (Vite: build.sourcemap = false; Next.js: productionBrowserSourceMaps = false) or upload them privately to your error tracker.' },
    });
  }

  const sb = opts.supabaseUrl && opts.anonKey
    ? { url: opts.supabaseUrl.replace(/\/$/, ''), anonKey: opts.anonKey, tables: [], buckets: [], rpcs: [] }
    : detectSupabase(site.files);
  if (sb) {
    if (opts.supabaseUrl && opts.anonKey) Object.assign(sb, detectSupabase(site.files) || {}, { url: opts.supabaseUrl.replace(/\/$/, ''), anonKey: opts.anonKey });
    for (const t of opts.tables || []) if (!sb.tables.includes(t)) sb.tables.push(t);
    res.backend = 'Supabase';
    log(`Found Supabase. Testing every table as a stranger${opts.noSignup && !opts.logins?.length ? '' : ' and as a logged-in user'}…`);
    const s = await scanSupabase(sb, opts, log);
    res.findings.push(...s.findings);
    res.tableResults = s.tableResults;
    res.tablesChecked = s.tablesChecked;
    res.testedAsUser = !!s.tester;
    res.testUsers = s.users.filter((u) => u.created).map((u) => u.email);
  }
  if (fb.projectId) {
    res.backend = res.backend ? res.backend + ' + Firebase' : 'Firebase';
    res.findings.push(...await scanFirebase(fb, log));
  }
  log('Checking for downloadable secret files (.env, .git)…');
  res.findings.push(...await scanExposedFiles(site.base));

  res.fixes = buildFixes(res.findings, { target });
  res.durationMs = Date.now() - startedAt;
  return res;
}
