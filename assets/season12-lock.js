(() => {
  'use strict';
  const payload = JSON.parse(document.getElementById('s12-payload').textContent);
  const form = document.getElementById('s12-login');
  const password = document.getElementById('s12-password');
  const button = document.getElementById('s12-submit');
  const status = document.getElementById('s12-status');
  const storageName = 'lanky.season12.' + payload.salt;
  const lifetime = 8 * 60 * 60 * 1000;
  const decode = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
  const encode = value => btoa(String.fromCharCode(...new Uint8Array(value)));
  function readSession() {
    try {
      const saved = JSON.parse(sessionStorage.getItem(storageName));
      if (saved && saved.expires > Date.now()) return saved;
      sessionStorage.removeItem(storageName);
    } catch (_) { /* Storage may be unavailable; password unlock still works. */ }
    return null;
  }
  async function show(keyBytes, expires) {
    const key = await crypto.subtle.importKey('raw', keyBytes, 'AES-GCM', false, ['decrypt']);
    const clear = await crypto.subtle.decrypt({name: 'AES-GCM', iv: decode(payload.iv)}, key, decode(payload.data));
    const content = JSON.parse(new TextDecoder().decode(clear));
    let html = content.html;
    if (content.source) {
      const sourceUrl = URL.createObjectURL(new Blob([content.source.text], {type: 'text/markdown;charset=utf-8'}));
      html = html.split(content.source.href).join(sourceUrl);
    }
    try { sessionStorage.setItem(storageName, JSON.stringify({key: encode(keyBytes), expires})); } catch (_) {}
    const controls = '<div style="position:fixed;right:16px;bottom:16px;z-index:9999"><button id="s12-lock-now" style="padding:10px 16px;border:1px solid #22d3ee;border-radius:8px;background:#11141b;color:#f0f2f6;cursor:pointer">Lock write-ups</button></div>';
    const script = '<script>(()=>{const n=' + JSON.stringify(storageName) + ';const expiry=' + expires + ';document.getElementById("s12-lock-now").addEventListener("click",()=>{try{sessionStorage.removeItem(n)}catch(_){}location.reload()});window.addEventListener("pageshow",()=>{try{if(Date.now()>=expiry||!sessionStorage.getItem(n))location.reload()}catch(_){}});setTimeout(()=>{try{sessionStorage.removeItem(n)}catch(_){}location.reload()},Math.max(0,expiry-Date.now()));})();<\/script>';
    html = html.replace(/<\/body>/i, () => controls + script + '</body>');
    document.open();
    document.write(html);
    document.close();
  }
  async function derive(value) {
    const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(value), 'PBKDF2', false, ['deriveBits']);
    return crypto.subtle.deriveBits({name: 'PBKDF2', salt: decode(payload.salt), iterations: payload.iterations, hash: 'SHA-256'}, material, 256);
  }
  form.addEventListener('submit', async event => {
    event.preventDefault();
    button.disabled = true;
    status.textContent = 'Unlocking.';
    try {
      await show(await derive(password.value), Date.now() + lifetime);
      password.value = '';
    } catch (_) {
      status.textContent = 'Could not unlock. Check the password and try again.';
      password.value = '';
      password.focus();
      button.disabled = false;
    }
  });
  if (!window.isSecureContext || !crypto.subtle) {
    status.textContent = 'Open this page over HTTPS in a current browser to unlock it.';
    button.disabled = true;
    return;
  }
  const saved = readSession();
  if (saved) {
    button.disabled = true;
    status.textContent = 'Unlocking.';
    show(decode(saved.key), saved.expires).catch(() => {
      try { sessionStorage.removeItem(storageName); } catch (_) {}
      button.disabled = false;
      status.textContent = 'Enter the shared password to continue.';
    });
  }
})();
