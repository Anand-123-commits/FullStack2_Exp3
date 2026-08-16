async function postJSON(url, body, token) {
  const opts = { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) };
  if (token) opts.headers['Authorization'] = `Bearer ${token}`;
  const res = await fetch(url, opts);
  return { ok: res.ok, status: res.status, body: await res.json().catch(()=>null) };
}

async function getJSON(url, token) {
  const headers = token ? { 'Authorization': `Bearer ${token}` } : {};
  const res = await fetch(url, { headers });
  return { ok: res.ok, status: res.status, body: await res.json().catch(()=>null) };
}

function $(id){return document.getElementById(id)}

const tokenEl = $('token');
const respEl = $('response');

function setToken(t){
  if (t) { localStorage.setItem('jwt', t); tokenEl.textContent = t; }
  else { localStorage.removeItem('jwt'); tokenEl.textContent = '(no token)'; }
}

function showResp(obj){ respEl.textContent = JSON.stringify(obj, null, 2); }

window.addEventListener('load', ()=>{
  const saved = localStorage.getItem('jwt');
  if (saved) tokenEl.textContent = saved;

  $('registerForm').addEventListener('submit', async e=>{
    e.preventDefault();
    const form = e.target;
    const body = { username: form.username.value, password: form.password.value, role: form.role.value };
    const res = await postJSON('/api/auth/register', body);
    showResp(res);
    if (res.ok && res.body && res.body.token) setToken(res.body.token);
  });

  $('loginForm').addEventListener('submit', async e=>{
    e.preventDefault();
    const form = e.target;
    const body = { username: form.username.value, password: form.password.value };
    const res = await postJSON('/api/auth/login', body);
    showResp(res);
    if (res.ok && res.body && res.body.token) setToken(res.body.token);
  });

  $('btnProfile').addEventListener('click', async ()=>{
    const token = localStorage.getItem('jwt');
    const res = await getJSON('/api/profile', token);
    showResp(res);
  });

  $('btnAdminUsers').addEventListener('click', async ()=>{
    const token = localStorage.getItem('jwt');
    const res = await getJSON('/api/admin/users', token);
    showResp(res);
  });

  $('btnLogout').addEventListener('click', ()=>{ setToken(null); showResp('(logged out)'); });
});
