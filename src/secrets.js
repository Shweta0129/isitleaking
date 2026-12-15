// Secret keys that must never be in code a browser downloads.
// Each rule says what it is, how bad it is, and where to rotate it.

import { decodeJwt, maskSecret } from './util.js';

export const RULES = [
  { id: 'openai', name: 'OpenAI API key', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}/g, sev: 'critical', rotate: 'https://platform.openai.com/api-keys', impact: 'Anyone can run up your OpenAI bill.' },
  { id: 'openai-legacy', name: 'OpenAI API key', re: /\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b/g, sev: 'critical', rotate: 'https://platform.openai.com/api-keys', impact: 'Anyone can run up your OpenAI bill.' },
  { id: 'anthropic', name: 'Anthropic API key', re: /\bsk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{60,}/g, sev: 'critical', rotate: 'https://console.anthropic.com/settings/keys', impact: 'Anyone can run up your Claude API bill.' },
  { id: 'openrouter', name: 'OpenRouter API key', re: /\bsk-or-v1-[a-f0-9]{64}\b/g, sev: 'critical', rotate: 'https://openrouter.ai/settings/keys', impact: 'Anyone can spend your OpenRouter credit.' },
  { id: 'groq', name: 'Groq API key', re: /\bgsk_[A-Za-z0-9]{48,}\b/g, sev: 'high', rotate: 'https://console.groq.com/keys', impact: 'Anyone can use your Groq quota.' },
  { id: 'xai', name: 'xAI (Grok) API key', re: /\bxai-[A-Za-z0-9]{70,}\b/g, sev: 'critical', rotate: 'https://console.x.ai', impact: 'Anyone can run up your xAI bill.' },
  { id: 'replicate', name: 'Replicate API token', re: /\br8_[A-Za-z0-9]{37}\b/g, sev: 'critical', rotate: 'https://replicate.com/account/api-tokens', impact: 'Anyone can run paid models on your account.' },
  { id: 'huggingface', name: 'Hugging Face token', re: /\bhf_[A-Za-z0-9]{34,}\b/g, sev: 'high', rotate: 'https://huggingface.co/settings/tokens', impact: 'Access to your Hugging Face account and private models.' },
  { id: 'stripe-live', name: 'Stripe LIVE secret key', re: /\b(?:sk|rk)_live_[A-Za-z0-9]{20,}\b/g, sev: 'critical', rotate: 'https://dashboard.stripe.com/apikeys', impact: 'Anyone can issue refunds, read customers and move money.' },
  { id: 'stripe-test', name: 'Stripe test secret key', re: /\b(?:sk|rk)_test_[A-Za-z0-9]{20,}\b/g, sev: 'medium', rotate: 'https://dashboard.stripe.com/test/apikeys', impact: 'Test mode only, but it shows a secret key is wired into the frontend.' },
  { id: 'supabase-secret', name: 'Supabase secret key', re: /\bsb_secret_[A-Za-z0-9_\-]{20,}/g, sev: 'critical', rotate: 'Supabase dashboard → Project Settings → API Keys', impact: 'Bypasses every database rule: full read/write/delete of all data.' },
  { id: 'github', name: 'GitHub token', re: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/g, sev: 'critical', rotate: 'https://github.com/settings/tokens', impact: 'Access to your repositories.' },
  { id: 'aws', name: 'AWS access key ID', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, sev: 'critical', rotate: 'AWS console → IAM → Security credentials', impact: 'Access to your AWS account (paired with a secret that is usually nearby).' },
  { id: 'slack-token', name: 'Slack token', re: /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/g, sev: 'high', rotate: 'https://api.slack.com/apps', impact: 'Read or post in your Slack.' },
  { id: 'slack-webhook', name: 'Slack webhook URL', re: /https:\/\/hooks\.slack\.com\/services\/[A-Z0-9]+\/[A-Z0-9]+\/[A-Za-z0-9]+/g, sev: 'medium', rotate: 'https://api.slack.com/apps', impact: 'Anyone can post messages into your Slack channel.' },
  { id: 'discord-webhook', name: 'Discord webhook URL', re: /https:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[\w-]+/g, sev: 'medium', rotate: 'Discord → Server settings → Integrations', impact: 'Anyone can post into your Discord channel.' },
  { id: 'sendgrid', name: 'SendGrid API key', re: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g, sev: 'critical', rotate: 'https://app.sendgrid.com/settings/api_keys', impact: 'Anyone can send email as you (phishing from your domain).' },
  { id: 'resend', name: 'Resend API key', re: /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/g, sev: 'critical', rotate: 'https://resend.com/api-keys', impact: 'Anyone can send email as you.' },
  { id: 'mailgun', name: 'Mailgun API key', re: /\bkey-[a-f0-9]{32}\b/g, sev: 'high', rotate: 'Mailgun → API Security', impact: 'Anyone can send email as you.' },
  { id: 'twilio', name: 'Twilio API key', re: /\bSK[0-9a-f]{32}\b/g, sev: 'high', rotate: 'https://console.twilio.com', impact: 'Anyone can send SMS / make calls on your bill.' },
  { id: 'private-key', name: 'Private key', re: /-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----/g, sev: 'critical', rotate: 'Generate a new key pair', impact: 'Whoever has it can impersonate your server or sign as you.' },
  { id: 'db-url', name: 'Database connection string with password', re: /\bpostgres(?:ql)?:\/\/[^:\s"'`/]+:[^@\s"'`]{3,}@[^\s"'`]+/g, sev: 'critical', rotate: 'Reset the database password', impact: 'Direct full access to your database, bypassing every rule.' },
  { id: 'mongo-url', name: 'MongoDB connection string with password', re: /\bmongodb(?:\+srv)?:\/\/[^:\s"'`/]+:[^@\s"'`]{3,}@[^\s"'`]+/g, sev: 'critical', rotate: 'Reset the database user password', impact: 'Direct full access to your database.' },
  { id: 'google-key', name: 'Google API key', re: /\bAIza[0-9A-Za-z_\-]{35}\b/g, sev: 'medium', rotate: 'https://console.cloud.google.com/apis/credentials', impact: 'Fine for Firebase config, but if this key also has Gemini / Maps / other paid APIs enabled without restrictions, anyone can bill you.' },
];

// Variable names that announce "this is a secret" even when the format is unknown.
const ENV_SECRET = /["'`]?((?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_)?[A-Z0-9_]*(?:SECRET|PRIVATE_KEY|SERVICE_ROLE|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|PASSWORD)[A-Z0-9_]*)["'`]?\s*[:=]\s*["'`]([^"'`\s]{16,200})["'`]/g;
const SAFE_ENV = /(ANON|PUBLISHABLE|PUBLIC_KEY|SITE_KEY|MEASUREMENT|FIREBASE_API_KEY|MAPBOX_ACCESS_TOKEN|POSTHOG|SENTRY_DSN|CLERK_PUBLISHABLE)/;

// Real keys are long random strings; error codes and labels ("auth/wrong-password") are not.
function looksRandom(v) {
  if (v.length < 20 || !/^[A-Za-z0-9_\-+=.:]+$/.test(v)) return false;
  if (!/[0-9]/.test(v) || !/[A-Za-z]/.test(v)) return false;
  if (/^[a-z]+([._\-:][a-z0-9]+)+$/.test(v)) return false; // dotted / dashed words
  const freq = {}; for (const c of v) freq[c] = (freq[c] || 0) + 1;
  const H = Object.values(freq).reduce((h, n) => h - (n / v.length) * Math.log2(n / v.length), 0);
  return H > 3.6;
}

const JWT_RE = /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;

export function scanSecrets(files, firebaseApiKeys = new Set()) {
  const findings = [];
  const seen = new Set();
  const add = (key, f) => { if (!seen.has(key)) { seen.add(key); findings.push(f); } };

  for (const file of files) {
    const body = file.body;
    for (const rule of RULES) {
      rule.re.lastIndex = 0;
      let m;
      while ((m = rule.re.exec(body))) {
        const val = m[0];
        if (rule.id === 'google-key' && firebaseApiKeys.has(val)) continue;
        if (/x{6,}|your[_-]?key|example|placeholder|dummy|0{10,}/i.test(val)) continue;
        add(rule.id + val, {
          id: `secret-${rule.id}`,
          severity: rule.sev,
          category: 'Leaked secret',
          title: `${rule.name} is in your public JavaScript`,
          detail: `${rule.impact} Anyone who opens your site can copy it from the browser's developer tools in seconds.`,
          evidence: [`${maskSecret(val)}`, `found in ${file.url}`],
          fix: { kind: 'secret', rule, file: file.url },
        });
      }
    }
    // Supabase service_role JWTs (legacy keys)
    JWT_RE.lastIndex = 0;
    let j;
    while ((j = JWT_RE.exec(body))) {
      const d = decodeJwt(j[0]);
      if (d?.payload?.role === 'service_role') {
        add('sr' + j[0], {
          id: 'secret-supabase-service-role',
          severity: 'critical',
          category: 'Leaked secret',
          title: 'Supabase service_role key is in your public JavaScript',
          detail: 'This is the master key. It ignores every Row Level Security rule: anyone who copies it can read, change or delete ALL of your data and users.',
          evidence: [maskSecret(j[0]), `project: ${d.payload.ref || 'unknown'}`, `found in ${file.url}`],
          fix: { kind: 'secret', rule: { id: 'supabase-service-role', name: 'Supabase service_role key', rotate: 'Supabase dashboard → Project Settings → API Keys (roll the JWT secret / disable legacy keys)' }, file: file.url },
        });
      }
    }
    ENV_SECRET.lastIndex = 0;
    let e;
    while ((e = ENV_SECRET.exec(body))) {
      const [, name, val] = e;
      if (SAFE_ENV.test(name) || /^eyJ/.test(val) || !looksRandom(val)) continue;
      if (RULES.some((r) => { r.re.lastIndex = 0; return r.re.test(val); })) continue; // already reported
      add('env' + name + val, {
        id: 'secret-env-var',
        severity: 'high',
        category: 'Leaked secret',
        title: `Secret-looking variable ${name} is in your public JavaScript`,
        detail: `${/^(NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_)/.test(name) ? `The ${name.split('_')[0]}_ prefix tells your framework to ship this value to every visitor's browser. ` : ''}If this is a real secret, treat it as leaked.`,
        evidence: [`${name} = ${maskSecret(val)}`, `found in ${file.url}`],
        fix: { kind: 'secret', rule: { id: 'env', name }, file: file.url },
      });
    }
  }
  return findings;
}
