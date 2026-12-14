/* SIM Aliado Seguro · comportamiento opcional. Todo funciona sin este archivo. */
(function () {
  'use strict';
  var doc = document;
  doc.documentElement.classList.add('js');

  function $(sel, ctx) { return (ctx || doc).querySelector(sel); }
  function $$(sel, ctx) { return Array.prototype.slice.call((ctx || doc).querySelectorAll(sel)); }

  /* ---------- copiar ---------- */
  function copyText(text) {
    if (navigator.clipboard && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (ok, fail) {
      var t = doc.createElement('textarea');
      t.value = text; t.setAttribute('readonly', '');
      t.style.position = 'fixed'; t.style.opacity = '0';
      doc.body.appendChild(t); t.select();
      var done = false;
      try { done = doc.execCommand('copy'); } catch (e) { done = false; }
      doc.body.removeChild(t);
      done ? ok() : fail();
    });
  }
  function flashLabel(btn, text) {
    if (!btn.dataset.label) btn.dataset.label = btn.textContent;
    btn.textContent = text;
    clearTimeout(btn._t);
    btn._t = setTimeout(function () { btn.textContent = btn.dataset.label; }, 1500);
  }
  function codesOf(sel) {
    var root = $(sel);
    if (!root) return '';
    return $$('code', root).map(function (c) { return c.textContent.trim(); }).join('\n');
  }

  doc.addEventListener('click', function (e) {
    var t = e.target.closest('[data-copy],[data-copy-target],[data-download-target],[data-print],[data-dismiss],[data-fill-user],a[data-confirm],[data-toggle-pw]');
    if (!t) return;

    if (t.hasAttribute('data-copy') || t.hasAttribute('data-copy-target')) {
      var txt = t.hasAttribute('data-copy') ? t.getAttribute('data-copy') : codesOf(t.getAttribute('data-copy-target'));
      copyText(txt).then(function () { flashLabel(t, 'Copiado'); }, function () { flashLabel(t, 'No se pudo'); });
    } else if (t.hasAttribute('data-download-target')) {
      var blob = new Blob([codesOf(t.getAttribute('data-download-target')) + '\n'], { type: 'text/plain' });
      var a = doc.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = t.getAttribute('data-filename') || 'codigos-recuperacion.txt';
      doc.body.appendChild(a); a.click(); doc.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
    } else if (t.hasAttribute('data-print')) {
      window.print();
    } else if (t.hasAttribute('data-dismiss')) {
      var f = t.closest('.flash');
      if (f) f.remove();
    } else if (t.hasAttribute('data-fill-user')) {
      var form = $('form[method="post"]');
      var u = $('input[name="username"]', form), p = $('input[name="password"]', form);
      if (u) u.value = t.getAttribute('data-fill-user');
      if (p) { p.value = t.getAttribute('data-fill-pass') || ''; p.dispatchEvent(new Event('input', { bubbles: true })); }
      var go = $('button:not([type="button"])', form);
      if (go) go.focus();
    } else if (t.hasAttribute('data-toggle-pw')) {
      var inp = doc.getElementById(t.getAttribute('aria-controls'));
      if (!inp) return;
      var show = inp.type === 'password';
      inp.type = show ? 'text' : 'password';
      t.textContent = show ? 'Ocultar' : 'Mostrar';
      t.setAttribute('aria-pressed', show ? 'true' : 'false');
    } else if (t.matches('a[data-confirm]')) {
      if (!window.confirm(t.getAttribute('data-confirm'))) e.preventDefault();
    }
  });

  /* ---------- confirmaciones ---------- */
  doc.addEventListener('submit', function (e) {
    var sub = e.submitter;
    var msg = (sub && sub.getAttribute('data-confirm')) || e.target.getAttribute('data-confirm');
    if (msg && !window.confirm(msg)) e.preventDefault();
  });

  /* ---------- continuar tras guardar códigos ---------- */
  $$('[data-gate]').forEach(function (box) {
    var link = $(box.getAttribute('data-gate'));
    if (!link) return;
    function sync() {
      link.setAttribute('aria-disabled', box.checked ? 'false' : 'true');
      link.classList.toggle('btn-disabled', !box.checked);
    }
    link.addEventListener('click', function (e) { if (!box.checked) e.preventDefault(); });
    box.addEventListener('change', sync);
    sync();
  });

  /* ---------- filtro de tablas ---------- */
  $$('[data-filter-table]').forEach(function (input) {
    var table = $(input.getAttribute('data-filter-table'));
    if (!table) return;
    var rows = $$('tbody tr', table);
    var note = doc.createElement('p');
    note.className = 'count'; note.hidden = true; note.setAttribute('role', 'status');
    table.closest('.ledger-wrap').insertAdjacentElement('afterend', note);
    input.addEventListener('input', function () {
      var q = input.value.trim().toLowerCase(), shown = 0;
      rows.forEach(function (r) {
        var hit = !q || r.textContent.toLowerCase().indexOf(q) !== -1;
        r.hidden = !hit;
        if (hit) shown++;
      });
      note.hidden = !(q && shown === 0);
      note.textContent = 'Ningún registro coincide con “' + input.value.trim() + '”.';
    });
  });

  /* ---------- fuerza de la contraseña (solo orienta, nunca bloquea) ---------- */
  $$('input[data-strength]').forEach(function (input) {
    var box = $(input.getAttribute('data-strength'));
    if (!box) return;
    box.hidden = false;
    var label = $('[data-strength-label]', box);
    var words = ['Escribe una contraseña', 'Débil', 'Regular', 'Buena', 'Fuerte'];
    function run() {
      var v = input.value;
      var res = {
        len: v.length >= 12,
        'case': /[a-záéíóúñü]/.test(v) && /[A-ZÁÉÍÓÚÑÜ]/.test(v),
        num: /[0-9]/.test(v)
      };
      var level = (res.len ? 1 : 0) + (res['case'] ? 1 : 0) + (res.num ? 1 : 0) + (v.length >= 16 && res.len ? 1 : 0);
      if (!v) level = 0;
      box.setAttribute('data-level', level);
      label.textContent = words[level];
      $$('[data-check]', box).forEach(function (li) {
        var ok = res[li.getAttribute('data-check')];
        li.classList.toggle('ok', ok);
        $('[data-state]', li).textContent = ok ? ' (cumplido)' : ' (pendiente)';
      });
    }
    input.addEventListener('input', run);
    run();
  });

  /* ---------- zona de carga ---------- */
  function fmtSize(n) {
    if (n < 1024) return n + ' B';
    if (n < 1048576) return (n / 1024).toFixed(1) + ' KB';
    return (n / 1048576).toFixed(1) + ' MB';
  }
  $$('[data-drop]').forEach(function (zone) {
    var input = $('input[type="file"]', zone);
    var info = $('[data-drop-info]', zone.parentNode);
    var row = $('[data-drop-hash-row]', info), hashEl = $('[data-drop-hash]', info);
    var limit = parseInt(zone.getAttribute('data-max'), 10) || 0;
    var tokenSeq = 0;
    ['dragenter', 'dragover'].forEach(function (n) { zone.addEventListener(n, function () { zone.classList.add('is-over'); }); });
    ['dragleave', 'drop'].forEach(function (n) { zone.addEventListener(n, function () { zone.classList.remove('is-over'); }); });
    input.addEventListener('change', function () {
      var f = input.files && input.files[0], seq = ++tokenSeq;
      row.hidden = true;
      if (!f) { info.hidden = true; return; }
      info.hidden = false;
      $('[data-drop-name]', info).textContent = f.name;
      $('[data-drop-size]', info).textContent = fmtSize(f.size) + (limit && f.size > limit ? ' (pasa del límite de ' + fmtSize(limit) + ')' : '');
      if (!(window.crypto && crypto.subtle && f.arrayBuffer) || f.size > 64 * 1048576) return;
      f.arrayBuffer().then(function (buf) { return crypto.subtle.digest('SHA-256', buf); }).then(function (d) {
        if (seq !== tokenSeq) return;
        hashEl.textContent = Array.prototype.map.call(new Uint8Array(d), function (b) { return ('0' + b.toString(16)).slice(-2); }).join('');
        row.hidden = false;
      }, function () {});
    });
  });

  /* ---------- código de 6 dígitos ---------- */
  $$('[data-otp]').forEach(function (wrap) {
    var real = $('input[name="code"]', wrap);
    if (!real) return;
    var N = 6, boxes = [];
    var group = doc.createElement('div');
    group.className = 'otp-boxes'; group.setAttribute('role', 'group');
    group.setAttribute('aria-label', 'Código de 6 dígitos');
    for (var i = 0; i < N; i++) {
      var b = doc.createElement('input');
      b.type = 'text'; b.inputMode = 'numeric'; b.maxLength = 1; b.autocomplete = i === 0 ? 'one-time-code' : 'off';
      b.setAttribute('aria-label', 'Dígito ' + (i + 1) + ' de ' + N);
      group.appendChild(b); boxes.push(b);
    }
    var msg = doc.createElement('p');
    msg.className = 'otp-msg'; msg.setAttribute('role', 'alert'); msg.hidden = true;
    var lab = $('label[for="' + real.id + '"]', wrap);
    real.removeAttribute('required'); real.type = 'hidden';
    real.parentNode.insertBefore(group, real);
    group.insertAdjacentElement('afterend', msg);
    if (lab) lab.removeAttribute('for');

    function sync() { real.value = boxes.map(function (x) { return x.value; }).join(''); msg.hidden = true; }
    function fill(digits, from) {
      for (var k = 0; k < digits.length && from + k < N; k++) boxes[from + k].value = digits[k];
      sync();
      boxes[Math.min(from + digits.length, N - 1)].focus();
    }
    boxes.forEach(function (box, idx) {
      box.addEventListener('input', function () {
        var d = box.value.replace(/\D/g, '');
        box.value = '';
        if (d) fill(d.split(''), idx); else sync();
      });
      box.addEventListener('keydown', function (e) {
        var name = e["key"];
        if (name === 'Backspace' && !box.value && idx > 0) { boxes[idx - 1].value = ''; boxes[idx - 1].focus(); sync(); e.preventDefault(); }
        else if (name === 'ArrowLeft' && idx > 0) { boxes[idx - 1].focus(); e.preventDefault(); }
        else if (name === 'ArrowRight' && idx < N - 1) { boxes[idx + 1].focus(); e.preventDefault(); }
      });
      box.addEventListener('paste', function (e) {
        var d = ((e.clipboardData || window.clipboardData).getData('text') || '').replace(/\D/g, '').slice(0, N);
        if (!d) return;
        e.preventDefault();
        fill(d.split(''), d.length === N ? 0 : idx);
      });
      box.addEventListener('focus', function () { box.select(); });
    });
    var start = real.value.replace(/\D/g, '').slice(0, N);
    if (start) fill(start.split(''), 0);
    boxes[0].focus();
    if (real.form) real.form.addEventListener('submit', function (e) {
      if (real.value.length !== N) {
        e.preventDefault();
        msg.textContent = 'Escribe los 6 dígitos del código.'; msg.hidden = false;
        boxes[real.value.length].focus();
      }
    });
  });

  /* ---------- cuenta atrás de la ventana de 30 s ---------- */
  var serverNow = parseFloat(doc.body.getAttribute('data-server-now'));
  $$('[data-countdown]').forEach(function (el) {
    if (isNaN(serverNow)) { el.hidden = true; return; }
    var offset = serverNow * 1000 - Date.now();
    var fg = $('.ring-fg', el), num = $('.count-n', el), C = 2 * Math.PI * 22;
    fg.style.strokeDasharray = C.toFixed(2);
    function tick() {
      var now = (Date.now() + offset) / 1000, left = 30 - Math.floor(now % 30);
      num.textContent = left;
      fg.style.strokeDashoffset = (C * (1 - (30 - (now % 30)) / 30)).toFixed(2);
      el.classList.toggle('low', left <= 5);
    }
    tick(); setInterval(tick, 250);
  });

  /* ---------- menú móvil: Escape lo cierra ---------- */
  doc.addEventListener('keydown', function (e) {
    if (e["key"] !== 'Escape') return;
    var d = $('details.topmenu[open]');
    if (d) { d.removeAttribute('open'); $('summary', d).focus(); }
  });
})();
