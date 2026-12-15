import { sortFindings } from './util.js';

const C = process.stdout.isTTY && !process.env.NO_COLOR
  ? { r: '\x1b[31m', y: '\x1b[33m', g: '\x1b[32m', b: '\x1b[1m', d: '\x1b[2m', c: '\x1b[36m', m: '\x1b[35m', x: '\x1b[0m', bgR: '\x1b[41m\x1b[97m', bgG: '\x1b[42m\x1b[30m', bgY: '\x1b[43m\x1b[30m' }
  : new Proxy({}, { get: () => '' });

const SEV = { critical: ['CRITICAL', C.bgR], high: ['HIGH', C.r], medium: ['MEDIUM', C.y], low: ['LOW', C.c], info: ['INFO', C.d] };

export function verdict(findings, res) {
  const n = (s) => findings.filter((f) => f.severity === s).length;
  if (n('critical') || n('high')) return { level: 'red', label: 'LEAKING', sub: `${n('critical')} critical, ${n('high')} high` };
  if (n('medium')) return { level: 'amber', label: 'NEEDS ATTENTION', sub: `${n('medium')} medium` };
  if (res?.apiResults?.length && !res.tablesChecked) {
    const locked = res.apiResults.flatMap((a) => a.endpoints).filter((e) => e.result === 'locked').length;
    return { level: 'green', label: 'NO LEAKS FOUND', sub: `${locked} private endpoint(s) on your server refuse strangers. Not tested yet: whether one user can see another user's data.` };
  }
  if (res && !res.backend) return { level: 'green', label: 'NO LEAKS IN YOUR WEBSITE CODE', sub: "No Supabase or Firebase found, so your database wasn't tested. If your app has its own server, check that each user can only reach their own data." };
  return { level: 'green', label: 'NO LEAKS FOUND', sub: 'nothing obvious from the outside' };
}

export function printReport(res) {
  const f = sortFindings(res.findings);
  const v = verdict(f, res);
  const bg = v.level === 'red' ? C.bgR : v.level === 'amber' ? C.bgY : C.bgG;
  console.log('\n' + bg + C.b + `  ${v.label}  ` + C.x + '  ' + C.d + v.sub + C.x + '\n');
  if (res.tableResults?.length) {
    console.log(C.b + 'Database tables' + C.x + C.d + '   (rows visible to a stranger | to a fresh logged-in user)' + C.x);
    for (const t of res.tableResults) {
      const leak = (typeof t.anon === 'number' && t.anon > 0 && (t.sensitive.length || t.owner)) || (t.sensitive.length && typeof t.auth === 'number' && t.auth > 0 && t.authOthers);
      const ok = (x) => (x === 'blocked' || x === 0 ? C.g + String(x) + C.x : typeof x === 'number' ? C.r + x + C.x : C.d + x + C.x);
      console.log(`  ${leak ? C.r + '✗' : C.g + '✓'}${C.x} ${t.table.padEnd(24)} stranger: ${ok(t.anon).padEnd(18)} logged-in: ${ok(t.auth)}${t.sensitive.length ? C.d + '  [' + t.sensitive.slice(0, 4).join(', ') + ']' + C.x : ''}`);
    }
    console.log('');
  }
  for (const a of res.apiResults || []) {
    console.log(C.b + 'Your server ' + a.base + C.x + C.d + '   (called without logging in)' + C.x);
    for (const e of a.endpoints) {
      const r = e.result === 'locked' ? C.g + 'locked (' + e.status + ')' : e.result === 'open' ? (e.sensitive?.length ? C.r : C.y) + 'OPEN (' + e.status + ')' : C.d + e.result + (e.status ? ' (' + e.status + ')' : '');
      console.log(`  ${(e.method + ' ' + e.path).padEnd(40)} ${r}${C.x}`);
    }
    console.log('');
  }
  for (const x of f) {
    const [lab, col] = SEV[x.severity];
    console.log(`${col}${C.b} ${lab} ${C.x} ${C.b}${x.title}${C.x}`);
    console.log(`  ${x.detail}`);
    for (const e of x.evidence || []) console.log(`  ${C.d}${e}${C.x}`);
    if (x.fixText) console.log(`  ${C.g}Fix:${C.x} ${x.fixText}`);
    console.log('');
  }
  if (res.coverage) {
    console.log(C.b + 'What we checked' + C.x);
    res.coverage.checked.forEach((c) => console.log('  ' + C.g + '✓' + C.x + ' ' + c));
    console.log(C.b + 'Not tested' + C.x);
    res.coverage.notTested.forEach((c) => console.log('  ' + C.d + '–' + C.x + ' ' + c));
    console.log('');
  }
  if (!f.length) console.log(C.g + 'Nothing found. That means nothing obvious from the outside, not "100% secure".' + C.x + '\n');
}

const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

export function htmlReport(res, fixes) {
  const f = sortFindings(res.findings);
  const v = verdict(f, res);
  const col = { red: '#ff3b3b', amber: '#ffb020', green: '#22c55e' }[v.level];
  const sevCol = { critical: '#ff3b3b', high: '#ff7a45', medium: '#ffb020', low: '#38bdf8', info: '#8b93a7' };
  const counts = ['critical', 'high', 'medium', 'low', 'info'].map((s) => [s, f.filter((x) => x.severity === s).length]);
  const tables = (res.tableResults || []).map((t) => {
    const risky = t.sensitive.length || t.owner;
    const cell = (x) => typeof x === 'number' && x > 0 ? `<td class="${risky ? 'bad' : 'muted'}">${x.toLocaleString()} rows${risky ? '' : ' (public content)'}</td>` : `<td class="ok">${x === 0 ? 'none visible' : esc(x)}</td>`;
    return `<tr><td><code>${esc(t.table)}</code></td>${cell(t.anon)}${cell(t.auth)}<td class="muted">${esc(t.sensitive.slice(0, 5).join(', '))}</td></tr>`;
  }).join('');
  const resCell = (e) => e.result === 'locked' ? `<td class="ok">locked, needs login (${e.status})</td>`
    : e.result === 'open' ? `<td class="${e.sensitive?.length ? 'bad' : 'muted'}">OPEN to anyone (${e.status})${e.sensitive?.length ? ': ' + esc(e.sensitive.slice(0, 4).join(', ')) : e.count != null ? ': ' + e.count + ' item(s)' : ''}</td>`
    : `<td class="muted">${esc(e.result)}${e.status ? ' (' + e.status + ')' : ''}${e.note ? ' · ' + esc(e.note) : ''}</td>`;
  const servers = (res.apiResults || []).map((a) => `<h2>Your server · ${esc(a.base)}</h2><p class="muted">Every endpoint we found${a.fromSpec ? ' (from its public API list)' : ' (from your site\'s code)'}, called without logging in. Private ones should say "locked".</p><table><tr><th>Endpoint</th><th>Without a login</th></tr>${a.endpoints.map((e) => `<tr><td><code>${esc(e.method + ' ' + e.path)}</code></td>${resCell(e)}</tr>`).join('')}</table>`).join('');
  const cov = res.coverage ? `<div class="cov"><div><h2>What we checked</h2><ul>${res.coverage.checked.map((c) => `<li class="yes">${esc(c)}</li>`).join('')}</ul></div><div><h2>Not tested</h2><ul>${res.coverage.notTested.map((c) => `<li class="no">${esc(c)}</li>`).join('')}</ul></div></div>` : '';
  const cards = f.map((x, i) => `
    <article class="card" style="--c:${sevCol[x.severity]}">
      <div class="sev">${x.severity.toUpperCase()}<span>${esc(x.category)}</span></div>
      <h3>${esc(x.title)}</h3>
      <p>${esc(x.detail)}</p>
      ${x.evidence?.length ? `<pre class="ev">${x.evidence.map(esc).join('\n')}</pre>` : ''}
      ${x.fixText ? `<div class="fix"><b>How to fix</b><p>${esc(x.fixText)}</p>${x.fixCode ? `<div class="code"><button onclick="cp(${i})">Copy</button><pre id="c${i}">${esc(x.fixCode)}</pre></div>` : ''}</div>` : ''}
    </article>`).join('');
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(v.label)} · isitleaking · ${esc(res.target)}</title>
<style>
:root{color-scheme:dark}*{box-sizing:border-box}body{margin:0;background:#0b0d12;color:#e7e9ee;font:16px/1.55 ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
main{max-width:920px;margin:0 auto;padding:40px 20px 80px}
.hero{border:1px solid #222838;border-radius:20px;padding:36px;background:radial-gradient(ellipse at top left,${col}22,transparent 60%),#10131b;margin-bottom:28px}
.target{color:#8b93a7;font-size:14px;letter-spacing:.02em}.verdict{font-size:clamp(40px,9vw,76px);font-weight:800;letter-spacing:-.03em;color:${col};margin:6px 0 4px;line-height:1}
.sub{color:#b5bccb;font-size:18px}.pills{display:flex;gap:8px;flex-wrap:wrap;margin-top:22px}.pill{padding:6px 12px;border-radius:999px;background:#181c27;font-size:14px;border:1px solid #232a3a}
.pill b{margin-right:6px}.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-top:22px}.meta div{background:#0d1017;border:1px solid #1d2230;border-radius:12px;padding:12px 14px}
.meta small{display:block;color:#8b93a7;font-size:12px;text-transform:uppercase;letter-spacing:.06em}.meta span{font-size:17px;font-weight:600}
h2{font-size:15px;text-transform:uppercase;letter-spacing:.08em;color:#8b93a7;margin:34px 0 12px}
table{width:100%;border-collapse:collapse;background:#10131b;border:1px solid #1d2230;border-radius:14px;overflow:hidden;font-size:15px}th,td{text-align:left;padding:10px 14px;border-bottom:1px solid #1a1f2c}th{color:#8b93a7;font-weight:500;font-size:13px}
.bad{color:#ff6b6b;font-weight:600}.ok{color:#4ade80}.muted{color:#8b93a7;font-size:13px}
.card{border:1px solid #1d2230;border-left:4px solid var(--c);background:#10131b;border-radius:14px;padding:20px 22px;margin-bottom:14px}
.sev{font-size:12px;font-weight:700;letter-spacing:.08em;color:var(--c)}.sev span{color:#8b93a7;font-weight:500;margin-left:10px;letter-spacing:.02em}
.card h3{margin:6px 0 6px;font-size:19px;line-height:1.3}.card p{margin:0 0 10px;color:#c3c9d6}
pre{margin:0;white-space:pre-wrap;word-break:break-word;font:13px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}.ev{background:#0b0d12;border-radius:10px;padding:10px 12px;color:#9aa3b5}
.fix{margin-top:14px;border-top:1px dashed #262d3d;padding-top:12px}.fix b{color:#4ade80;font-size:13px;text-transform:uppercase;letter-spacing:.06em}
.code{position:relative;background:#07090d;border:1px solid #1d2230;border-radius:10px;padding:12px;margin-top:8px;max-height:340px;overflow:auto}.code button{position:sticky;float:right;top:0;background:#1f2533;color:#e7e9ee;border:0;border-radius:8px;padding:5px 10px;cursor:pointer}
.cov{display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px}.cov ul{list-style:none;margin:0;padding:16px 18px;background:#10131b;border:1px solid #1d2230;border-radius:14px}.cov li{padding:6px 0 6px 26px;position:relative;color:#c3c9d6;font-size:15px}.cov li:before{position:absolute;left:0;font-weight:700}.cov .yes:before{content:'✓';color:#4ade80}.cov .no:before{content:'–';color:#8b93a7}
p.muted{margin:-4px 0 12px}
.prompt{background:#10131b;border:1px solid #1d2230;border-radius:14px;padding:18px}.foot{color:#6b7385;font-size:13px;margin-top:40px}
</style></head><body><main>
<section class="hero">
  <div class="target">${esc(res.target)} · scanned ${esc(new Date(res.startedAt).toLocaleString())}</div>
  <div class="verdict">${esc(v.label)}</div><div class="sub">${esc(v.sub)}</div>
  <div class="pills">${counts.filter(([, n]) => n).map(([s, n]) => `<span class="pill" style="color:${sevCol[s]}"><b>${n}</b>${s}</span>`).join('') || '<span class="pill" style="color:#4ade80">0 issues</span>'}</div>
  <div class="meta">
    <div><small>Backend</small><span>${esc(res.backend || 'none detected')}</span></div>
    <div><small>JS files scanned</small><span>${res.filesScanned}</span></div>
    ${res.apiResults?.length ? `<div><small>Endpoints checked</small><span>${res.apiResults.reduce((n, a) => n + a.endpoints.length, 0)}</span></div>` : `<div><small>Tables tested</small><span>${res.tablesChecked ?? 0}</span></div>`}
    <div><small>Tested as</small><span>${res.testedAsUser ? 'stranger + logged-in user' : 'stranger'}</span></div>
  </div>
</section>
${tables ? `<h2>What each table shows</h2><table><tr><th>Table</th><th>To a stranger</th><th>To another logged-in user</th><th>Sensitive columns</th></tr>${tables}</table>` : ''}
${servers}
<h2>Findings</h2>${cards || '<p>No issues found from the outside. That is not a guarantee: logic bugs in your own server code are invisible to any scanner.</p>'}
${fixes.prompt ? `<h2>Paste this into Lovable / Bolt / Cursor / Claude</h2><div class="code prompt"><button onclick="cp('p')">Copy</button><pre id="cp">${esc(fixes.prompt)}</pre></div>` : ''}
${cov}
<p class="foot">Generated by isitleaking. Values are redacted. Only scan apps you own or have written permission to test.</p>
</main><script>function cp(i){const el=document.getElementById('c'+i);navigator.clipboard.writeText(el.innerText);event.target.textContent='Copied';setTimeout(()=>event.target.textContent='Copy',1200)}</script></body></html>`;
}
