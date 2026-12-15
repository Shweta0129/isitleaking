// Files that should never be downloadable from a website.
import { http } from './util.js';

const CHECKS = [
  { path: '/.env', test: (t) => /^\s*[A-Z_][A-Z0-9_]*\s*=/m.test(t), name: '.env file' },
  { path: '/.env.local', test: (t) => /^\s*[A-Z_][A-Z0-9_]*\s*=/m.test(t), name: '.env.local file' },
  { path: '/.env.production', test: (t) => /^\s*[A-Z_][A-Z0-9_]*\s*=/m.test(t), name: '.env.production file' },
  { path: '/.git/config', test: (t) => /\[core\]/.test(t), name: '.git folder' },
  { path: '/.git/HEAD', test: (t) => /^ref: refs\//.test(t), name: '.git folder' },
  { path: '/backup.sql', test: (t) => /(CREATE TABLE|INSERT INTO)/i.test(t), name: 'database dump' },
  { path: '/dump.sql', test: (t) => /(CREATE TABLE|INSERT INTO)/i.test(t), name: 'database dump' },
];

export async function scanExposedFiles(base) {
  const findings = [];
  const seen = new Set();
  for (const c of CHECKS) {
    const r = await http(new URL(c.path, base).href, { timeout: 8000 });
    if (!r.ok || !r.text || /^\s*<(!doctype|html)/i.test(r.text)) continue; // SPA fallback page, not the file
    if (!c.test(r.text) || seen.has(c.name)) continue;
    seen.add(c.name);
    const varNames = c.name.startsWith('.env') ? [...r.text.matchAll(/^\s*([A-Z_][A-Z0-9_]*)\s*=/gm)].map((m) => m[1]).slice(0, 10) : [];
    findings.push({
      id: 'exposed-file', severity: 'critical', category: 'Exposed file',
      title: `Your ${c.name} can be downloaded by anyone`,
      detail: c.name.startsWith('.env') ? 'This file usually holds every secret your app has: database passwords, API keys, payment keys.' : c.name === '.git folder' ? 'Anyone can rebuild your full source code and its history, including secrets you deleted later.' : 'Your database contents are downloadable.',
      evidence: [`GET ${c.path} → ${r.status}`, ...(varNames.length ? [`variables inside: ${varNames.join(', ')}`] : [])],
      fix: { kind: 'exposed', path: c.path, name: c.name },
    });
  }
  return findings;
}
