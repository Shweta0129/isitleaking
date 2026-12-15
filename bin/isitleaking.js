#!/usr/bin/env node
import { writeFileSync, mkdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { scan } from '../src/scan.js';
import { printReport, htmlReport, verdict } from '../src/report.js';

const HELP = `
isitleaking — is your vibe-coded app leaking user data or API keys?

  npx isitleaking <your-app-url> [options]

It loads your site like a visitor, finds secret keys in the JavaScript, finds
your Supabase/Firebase backend, and tests every table and storage bucket
twice: as a stranger, and as a brand-new logged-in user. Then it writes the
exact fix (SQL + a prompt to paste into Lovable/Bolt/Cursor).

Options
  --yes                 I confirm I own this app (skips the question)
  --login email:pass    Test as this existing user (repeatable). Default: we sign up
                        a throwaway user if your app allows instant sign-up.
  --no-signup           Never create a test user
  --no-api              Don't check your own server's endpoints
  --probe-writes        Also test if rows can be EDITED (writes a row's own value back,
                        so nothing changes). Off by default.
  --tables a,b,c        Extra table names to test
  --supabase-url URL    Use this Supabase URL + key instead of auto-detecting
  --anon-key KEY
  --out DIR             Where to write report.html, fix.sql, fix-prompt.md (default ./isitleaking-report)
  --json                Print JSON instead of the coloured report
  --verbose             Show every file fetched

Exit code is 1 when something critical or high is found (handy in CI).
Only scan apps you own or have written permission to test.
`;

function parseArgs(argv) {
  const o = { logins: [], tables: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === '--help' || a === '-h') o.help = true;
    else if (a === '--yes' || a === '-y' || a === '--i-own-this') o.yes = true;
    else if (a === '--login') { const v = next(); const k = v.indexOf(':'); o.logins.push({ email: v.slice(0, k), password: v.slice(k + 1) }); }
    else if (a === '--no-signup') o.noSignup = true;
    else if (a === '--no-api') o.noApi = true;
    else if (a === '--probe-writes') o.probeWrites = true;
    else if (a === '--tables') o.tables.push(...next().split(',').map((s) => s.trim()).filter(Boolean));
    else if (a === '--supabase-url') o.supabaseUrl = next();
    else if (a === '--anon-key') o.anonKey = next();
    else if (a === '--out') o.out = next();
    else if (a === '--json') o.json = true;
    else if (a === '--verbose' || a === '-v') o.verbose = true;
    else if (!a.startsWith('-')) o.url = a;
    else { console.error(`Unknown option ${a}`); process.exit(2); }
  }
  return o;
}

const o = parseArgs(process.argv.slice(2));
if (o.help || !o.url) { console.log(HELP); process.exit(o.help ? 0 : 2); }
if (!/^https?:\/\//.test(o.url)) o.url = 'https://' + o.url;
const host = new URL(o.url).host;

if (!o.yes) {
  if (!process.stdin.isTTY) { console.error('Add --yes to confirm you own this app.'); process.exit(2); }
  const rl = createInterface({ input: process.stdin, output: process.stdout });
  const a = await rl.question(`Only scan apps you own. Do you own ${host}? (y/N) `);
  rl.close();
  if (!/^y(es)?$/i.test(a.trim())) { console.log('Stopped.'); process.exit(2); }
}

const log = o.json ? () => {} : (m) => console.log('\x1b[2m' + m + '\x1b[0m');
let res;
try { res = await scan(o.url, o, log); }
catch (e) { console.error(`\n✗ ${e.message}`); process.exit(2); }

const outDir = resolve(o.out || 'isitleaking-report');
mkdirSync(outDir, { recursive: true });
writeFileSync(join(outDir, 'report.html'), htmlReport(res, res.fixes));
if (res.fixes.sql) writeFileSync(join(outDir, 'fix.sql'), res.fixes.sql);
if (res.fixes.prompt) writeFileSync(join(outDir, 'fix-prompt.md'), res.fixes.prompt + '\n');
const { fixes, ...plain } = res;
writeFileSync(join(outDir, 'report.json'), JSON.stringify({ ...plain, verdict: verdict(res.findings, res) }, (k, v) => (k === 'fix' ? undefined : v), 2));

if (o.json) console.log(JSON.stringify({ ...plain, verdict: verdict(res.findings, res) }, (k, v) => (k === 'fix' ? undefined : v), 2));
else {
  printReport(res);
  console.log(`Report: ${join(outDir, 'report.html')}`);
  if (res.fixes.sql) console.log(`Fix SQL: ${join(outDir, 'fix.sql')}  (run in Supabase → SQL Editor)`);
  if (res.fixes.prompt) console.log(`Fix prompt for your AI builder: ${join(outDir, 'fix-prompt.md')}`);
  if (res.testUsers?.length) console.log(`\x1b[2mTest account created: ${res.testUsers.join(', ')} (delete it in Supabase → Authentication → Users)\x1b[0m`);
  console.log(`\x1b[2mDone in ${(res.durationMs / 1000).toFixed(1)}s\x1b[0m`);
}
const bad = res.findings.some((f) => f.severity === 'critical' || f.severity === 'high');
process.exit(bad ? 1 : 0);
