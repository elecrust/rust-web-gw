(function () {
  'use strict';
  if (window.top !== window || window.__gwBar) return;
  window.__gwBar = true;
  var zh = /^zh/i.test(navigator.language || '');
  var T = zh ? { logout: '注销', user: '当前用户', confirm: '确定要注销吗?' }
             : { logout: 'Log out', user: 'Signed in as', confirm: 'Log out now?' };
  var KEY = '__gw_bar_pos';
  var host, root, wrap, label, open = false, dead = false;

  function mount() {
    if (host && host.isConnected) return;
    host = document.createElement('div');
    host.id = '__gw_bar';
    host.style.cssText = 'all:initial;position:fixed;z-index:2147483647;top:12px;right:12px;';
    root = host.attachShadow({ mode: 'closed' });
    root.innerHTML =
      '<style>' +
      ':host{all:initial}' +
      '.w{font:13px/1.4 system-ui,-apple-system,"Segoe UI",sans-serif;color:#1f2937;display:flex;align-items:center;gap:8px;' +
      'flex-direction:row-reverse;opacity:.55;transition:opacity .15s}' +
      '.w:hover,.w.o{opacity:1}' +
      '.b{width:30px;height:30px;border-radius:50%;border:0;background:#4f46e5;color:#fff;cursor:pointer;' +
      'box-shadow:0 1px 4px rgba(0,0,0,.35);font:600 14px/30px system-ui,sans-serif;padding:0;text-align:center;touch-action:none}' +
      '.p{display:none;align-items:center;gap:10px;background:#fff;border:1px solid #d1d5db;border-radius:16px;' +
      'padding:4px 6px 4px 12px;box-shadow:0 2px 8px rgba(0,0,0,.25);white-space:nowrap}' +
      '.o .p{display:flex}' +
      '.u{max-width:160px;overflow:hidden;text-overflow:ellipsis}' +
      'a{color:#fff;background:#ef4444;border-radius:12px;padding:3px 10px;text-decoration:none;cursor:pointer}' +
      'a:hover{background:#dc2626}' +
      '</style>' +
      '<div class="w"><button class="b" type="button" title="">?</button>' +
      '<div class="p"><span class="u"></span><a href="/__gw_auth/logout"></a></div></div>';
    wrap = root.querySelector('.w');
    label = root.querySelector('.u');
    var btn = root.querySelector('.b');
    var out = root.querySelector('a');
    out.textContent = T.logout;
    try {
      var pos = JSON.parse(localStorage.getItem(KEY) || 'null');
      if (pos && isFinite(pos.x) && isFinite(pos.y)) place(pos.x, pos.y);
    } catch (e) {}
    // click toggles, drag moves
    var sx, sy, ox, oy, moved, down = false;
    btn.addEventListener('pointerdown', function (e) {
      down = true; moved = false; sx = e.clientX; sy = e.clientY;
      var r = host.getBoundingClientRect(); ox = r.left; oy = r.top;
      btn.setPointerCapture(e.pointerId);
    });
    btn.addEventListener('pointermove', function (e) {
      if (!down) return;
      if (Math.abs(e.clientX - sx) + Math.abs(e.clientY - sy) > 4) moved = true;
      if (moved) place(ox + e.clientX - sx, oy + e.clientY - sy);
    });
    btn.addEventListener('pointerup', function () {
      if (!down) return;
      down = false;
      if (moved) {
        var r = host.getBoundingClientRect();
        try { localStorage.setItem(KEY, JSON.stringify({ x: r.left, y: r.top })); } catch (e) {}
      } else {
        open = !open;
        wrap.className = 'w' + (open ? ' o' : '');
      }
    });
    out.addEventListener('click', function (e) {
      if (!confirm(T.confirm)) e.preventDefault();
    });
    (document.body || document.documentElement).appendChild(host);
  }

  function place(x, y) {
    x = Math.max(0, Math.min(x, window.innerWidth - 40));
    y = Math.max(0, Math.min(y, window.innerHeight - 40));
    host.style.left = x + 'px'; host.style.top = y + 'px'; host.style.right = 'auto';
  }

  function setUser(name) {
    label.textContent = name;
    root.querySelector('.b').textContent = (name || '?').trim().charAt(0).toUpperCase() || '?';
    root.querySelector('.b').title = T.user + ': ' + name;
  }

  mount();
  fetch('/__gw_auth/whoami', { credentials: 'same-origin', cache: 'no-store' })
    .then(function (r) { return r.ok ? r.json() : null; })
    .then(function (j) { if (j) setUser(j.name || j.user); else { dead = true; host.remove(); } })
    .catch(function () {});

  // Re-mount if a SPA replaces <body>.
  new MutationObserver(function () {
    if (!dead && host && !host.isConnected) (document.body || document.documentElement).appendChild(host);
  }).observe(document.documentElement, { childList: true, subtree: false });
  window.addEventListener('resize', function () {
    var r = host.getBoundingClientRect(); if (host.style.left) place(r.left, r.top);
  });
})();
