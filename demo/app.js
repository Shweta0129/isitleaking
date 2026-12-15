import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const cfg = window.WANDERLY;
const supabase = createClient(cfg.SUPABASE_URL, cfg.SUPABASE_ANON_KEY);
const $ = (id) => document.getElementById(id);
let user = null;

async function loadDestinations() {
  const { data } = await supabase.from('destinations').select('name,country,blurb');
  $('dest').innerHTML = (data || []).map((d) => `<div><b>${d.name}</b>, ${d.country} — ${d.blurb}</div>`).join('');
}

async function loadApp() {
  $('auth').classList.add('hidden'); $('app').classList.remove('hidden');
  $('who').textContent = user.email;
  const { data: p } = await supabase.from('profiles').select('*').eq('id', user.id).maybeSingle();
  if (p) { $('full_name').value = p.full_name || ''; $('passport').value = p.passport_number || ''; }
  const { data: msgs } = await supabase.from('messages').select('*').or(`sender_id.eq.${user.id},receiver_id.eq.${user.id}`).order('created_at');
  $('messages').innerHTML = (msgs || []).map((m) => `<div class="msg">${m.body}</div>`).join('') || '<p class="muted">No messages yet.</p>';
  await supabase.from('trips').select('*');
}

$('signin').onclick = async () => {
  const { data, error } = await supabase.auth.signInWithPassword({ email: $('email').value, password: $('password').value });
  if (error) return ($('authmsg').textContent = error.message);
  user = data.user; loadApp();
};
$('signup').onclick = async () => {
  const { data, error } = await supabase.auth.signUp({ email: $('email').value, password: $('password').value });
  if (error) return ($('authmsg').textContent = error.message);
  user = data.user; if (data.session) loadApp(); else $('authmsg').textContent = 'Check your email to confirm.';
};
$('save').onclick = async () => {
  await supabase.from('profiles').upsert({ id: user.id, email: user.email, full_name: $('full_name').value, passport_number: $('passport').value });
};
$('send').onclick = async () => {
  await supabase.from('messages').insert({ sender_id: user.id, body: $('body').value });
  $('body').value = ''; loadApp();
};
$('upload').onclick = async () => {
  const f = $('scan').files[0]; if (!f) return;
  await supabase.storage.from('passport-scans').upload(`${user.id}/${f.name}`, f);
};
// Mistake 4: calling OpenAI straight from the browser with a secret key.
$('idea').onclick = async () => {
  const r = await fetch('https://api.openai.com/v1/chat/completions', {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${cfg.VITE_OPENAI_API_KEY}` },
    body: JSON.stringify({ model: 'gpt-4o-mini', messages: [{ role: 'user', content: `3 short trip ideas for ${$('where').value}` }] }),
  });
  const j = await r.json(); $('ideas').textContent = j.choices?.[0]?.message?.content || 'Could not get ideas.';
};

loadDestinations();
