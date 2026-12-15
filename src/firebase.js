// Firebase checks: open Realtime Database and Firestore collections readable without login.
import { http, redactValue } from './util.js';

export function detectFirebase(files) {
  let projectId, apiKey, dbUrl;
  const collections = new Set();
  const apiKeys = new Set();
  for (const f of files) {
    const b = f.body;
    const p = /projectId\s*:\s*["'`]([a-z0-9-]{4,40})["'`]/.exec(b); if (p) projectId ||= p[1];
    const k = /apiKey\s*:\s*["'`](AIza[0-9A-Za-z_\-]{35})["'`]/.exec(b); if (k) { apiKey ||= k[1]; apiKeys.add(k[1]); }
    const d = /databaseURL\s*:\s*["'`](https:\/\/[a-z0-9-]+(?:-default-rtdb)?\.(?:firebaseio\.com|[a-z0-9-]+\.firebasedatabase\.app))["'`]/.exec(b); if (d) dbUrl ||= d[1];
    const re = /collection\(\s*[\w$.]+\s*,\s*["'`]([\w-]{1,60})["'`]/g; let m;
    while ((m = re.exec(b))) collections.add(m[1]);
    const re2 = /\.collection\(\s*["'`]([\w-]{1,60})["'`]/g;
    while ((m = re2.exec(b))) collections.add(m[1]);
  }
  if (!projectId) return { apiKeys };
  return { projectId, apiKey, dbUrl, collections: [...collections], apiKeys };
}

export async function scanFirebase(fb, log) {
  const findings = [];
  log(`Firebase project: ${fb.projectId}`);
  const rtdb = fb.dbUrl || `https://${fb.projectId}-default-rtdb.firebaseio.com`;
  const r = await http(`${rtdb}/.json?shallow=true`);
  if (r.ok && r.json && typeof r.json === 'object') {
    const keys = Object.keys(r.json);
    findings.push({
      id: 'firebase-rtdb-open', severity: 'critical', category: 'Database',
      title: 'Your Firebase Realtime Database is readable by anyone',
      detail: 'The database rules allow reads without login. Anyone can download the whole database with one request.',
      evidence: [`GET ${rtdb}/.json → top-level keys: ${keys.slice(0, 8).join(', ')}`],
      fix: { kind: 'firebase-rtdb' },
    });
  }
  for (const c of fb.collections.slice(0, 40)) {
    const q = await http(`https://firestore.googleapis.com/v1/projects/${fb.projectId}/databases/(default)/documents/${encodeURIComponent(c)}?pageSize=3${fb.apiKey ? `&key=${fb.apiKey}` : ''}`);
    if (q.ok && Array.isArray(q.json?.documents) && q.json.documents.length) {
      const fields = Object.keys(q.json.documents[0].fields || {});
      findings.push({
        id: 'firebase-firestore-open', severity: 'critical', category: 'Database', table: c,
        title: `Anyone can read Firestore collection "${c}"`,
        detail: 'Your Firestore security rules allow reads without login.',
        evidence: [`fields: ${fields.slice(0, 8).join(', ')}`, ...q.json.documents.slice(0, 2).map((d) => '• ' + redactValue(d.name.split('/').pop()))],
        fix: { kind: 'firestore', collection: c },
      });
    }
  }
  return findings;
}
