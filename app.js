/* Permit page. data/trips.json holds AES-GCM encrypted trips; the trip
   password is the only key, and decryption happens in the browser. */
(function () {
  'use strict';

  var DATA_URL = 'data/trips.json';
  var FALLBACK_ITERATIONS = 310000;
  var enc = new TextEncoder();
  var dec = new TextDecoder();
  var VIEW = (document.body && document.body.dataset.view === 'under1') ? 'under1' : 'main';
  var state = { trip: null, permits: [] };

  function b64ToBytes(b64) {
    var bin = atob(b64);
    var out = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function normalizePassword(pw) {
    return String(pw || '').normalize('NFC').replace(/\u00a0/g, ' ').trim();
  }

  async function deriveKey(password, salt, iterations) {
    var base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: b64ToBytes(salt), iterations: iterations, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']
    );
  }

  async function decryptTrip(password, entry, iterations) {
    var key = await deriveKey(password, entry.salt, iterations);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(entry.iv), tagLength: 128 }, key, b64ToBytes(entry.ct)
    );
    return JSON.parse(dec.decode(plain));
  }

  async function unlock(password) {
    var res = await fetch(DATA_URL, { cache: 'no-store' });
    if (!res.ok) throw new Error('data-unavailable');
    var data = await res.json();
    var iterations = (data.kdf && data.kdf.iterations) || FALLBACK_ITERATIONS;
    var results = await Promise.all((data.trips || []).map(function (entry) {
      return decryptTrip(password, entry, iterations).catch(function () { return null; });
    }));
    for (var i = 0; i < results.length; i++) if (results[i]) return results[i];
    return null;
  }

  var AR_DIGITS = ['٠','١','٢','٣','٤','٥','٦','٧','٨','٩'];
  function arNum(n) {
    return String(n).replace(/[0-9]/g, function (d) { return AR_DIGITS[+d]; });
  }

  function arNorm(s) {
    return String(s == null ? '' : s).toLowerCase()
      .replace(/[\u064B-\u0652\u0670\u0640\u06D6-\u06ED]/g, '')
      .replace(/[\u0623\u0625\u0622\u0671]/g, '\u0627')
      .replace(/\u0649/g, '\u064A')
      .replace(/\u0629/g, '\u0647')
      .replace(/\u0624/g, '\u0648')
      .replace(/\u0626/g, '\u064A')
      .replace(/[^\p{L}\p{N}\s]/gu, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  /* Highlight the query inside the name, matching the normalized text so
     "فاطمه" still marks "فاطمة". */
  function highlight(name, query) {
    var frag = document.createDocumentFragment();
    if (!query) { frag.appendChild(document.createTextNode(name)); return frag; }
    var normName = arNorm(name);
    var idx = normName.indexOf(query);
    if (idx === -1) { frag.appendChild(document.createTextNode(name)); return frag; }
    var words = String(name).split(/\s+/);
    var normPos = 0, startWord = -1, endWord = -1;
    for (var i = 0; i < words.length; i++) {
      var w = arNorm(words[i]);
      if (w === '') continue;
      var wStart = normPos, wEnd = normPos + w.length;
      if (startWord === -1 && idx < wEnd && idx >= wStart) startWord = i;
      if (idx + query.length <= wEnd && idx + query.length > wStart) { endWord = i; break; }
      normPos = wEnd + 1;
    }
    if (startWord === -1 || endWord === -1) { frag.appendChild(document.createTextNode(name)); return frag; }
    if (startWord > 0) frag.appendChild(document.createTextNode(words.slice(0, startWord).join(' ') + ' '));
    var mark = document.createElement('mark');
    mark.textContent = words.slice(startWord, endWord + 1).join(' ');
    frag.appendChild(mark);
    if (endWord < words.length - 1) frag.appendChild(document.createTextNode(' ' + words.slice(endWord + 1).join(' ')));
    return frag;
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text != null) n.textContent = text;
    return n;
  }

  /* The inside of one pilgrim's permit: visit row, permit number, the permit
     box itself, or the dashed slot while the barcode is not out yet. */
  function permitBody(p) {
    var body = el('div', 'permit-body');
    var rows = [];
    if (p.slot) rows.push(['ميعاد الزيارة', p.slot]);
    if (p.permit_no) rows.push(['رقم التصريح', p.permit_no]);
    if (p.group) rows.push(['المجموعة', p.group]);
    if (p.note) rows.push(['ملاحظة', p.note]);
    if (rows.length) {
      var dl = el('dl', 'rows');
      rows.forEach(function (r) {
        var row = el('div', 'row');
        row.appendChild(el('dt', null, r[0]));
        row.appendChild(el('dd', null, r[1]));
        dl.appendChild(row);
      });
      body.appendChild(dl);
    }

    var img = p.barcode && (p.barcode.img || p.barcode.image);
    if (img) {
      var shot = el('div', 'permit-shot');
      var im = el('img');
      im.src = img;
      im.alt = 'تصريح ' + (p.name || '');
      im.loading = 'lazy';
      im.decoding = 'async';
      shot.appendChild(im);
      body.appendChild(shot);
    } else if (p.hasPermit === false) {
      /* No permit at all yet: say so, and still show the name. */
      var wait = el('div', 'barcode');
      wait.textContent = 'لسه من غير تصريح';
      body.appendChild(wait);
    } else {
      var bar = el('div', 'barcode');
      bar.textContent = 'الباركود بيظهر قبل الميعاد بساعتين';
      body.appendChild(bar);
    }
    return body;
  }

  /* Under-a-year page: a plain card per pilgrim, always open. */
  function renderPermit(p, index, query) {
    var card = el('article', 'card');
    card.style.animationDelay = Math.min(index, 14) * 35 + 'ms';

    var head = el('div', 'card-head');
    if (p.n != null) head.appendChild(el('span', 'num', arNum(p.n)));
    var title = el('h2');
    title.appendChild(highlight(p.name || '', query));
    head.appendChild(title);
    card.appendChild(head);
    card.appendChild(permitBody(p));
    return card;
  }

  var SVG_NS = 'http://www.w3.org/2000/svg';
  function chevron() {
    var s = document.createElementNS(SVG_NS, 'svg');
    s.setAttribute('viewBox', '0 0 24 24');
    s.setAttribute('width', '20');
    s.setAttribute('height', '20');
    s.setAttribute('fill', 'none');
    s.setAttribute('stroke', 'currentColor');
    s.setAttribute('stroke-width', '2.4');
    s.setAttribute('stroke-linecap', 'round');
    s.setAttribute('stroke-linejoin', 'round');
    s.setAttribute('aria-hidden', 'true');
    var path = document.createElementNS(SVG_NS, 'path');
    path.setAttribute('d', 'M6 9l6 6 6-6');
    s.appendChild(path);
    return s;
  }

  var openEl = null;

  /* Keep the tapped row in view, under the sticky bar, without losing the list position. */
  function keepInView(head) {
    setTimeout(function () {
      var bar = document.querySelector('.appbar');
      var limit = bar ? bar.getBoundingClientRect().bottom : 0;
      var r = head.getBoundingClientRect();
      var slack = 8;
      if (r.top < limit + slack || r.top > window.innerHeight * 0.35) {
        var target = r.top + window.scrollY - limit - slack;
        window.scrollTo({ top: Math.max(0, target), behavior: 'smooth' });
      }
    }, 40);
  }

  function setOpen(person, open) {
    if (open === person.classList.contains('open')) return;
    if (open && openEl && openEl !== person) setOpen(openEl, false);

    var panel = person.querySelector('.panel');
    var head = person.querySelector('.person-head');
    if (!panel || !head) return;

    if (open) {
      person.classList.add('open');
      head.setAttribute('aria-expanded', 'true');
      openEl = person;
      panel.style.height = panel.scrollHeight + 'px';
      panel.addEventListener('transitionend', function onEnd(e) {
        if (e.propertyName !== 'height') return;
        panel.removeEventListener('transitionend', onEnd);
        if (person.classList.contains('open')) panel.style.height = 'auto';
      });
      var im = panel.querySelector('img');
      if (im && !im.complete) {
        im.addEventListener('load', function () {
          if (person.classList.contains('open')) panel.style.height = 'auto';
        }, { once: true });
      }
    } else {
      person.classList.remove('open');
      head.setAttribute('aria-expanded', 'false');
      panel.style.height = panel.scrollHeight + 'px';
      void panel.offsetHeight;
      panel.style.height = '0px';
      if (openEl === person) openEl = null;
    }
    keepInView(head);
  }

  /* One row per pilgrim; tapping the row opens that permit in place. */
  function renderPerson(p, index, query) {
    var person = el('article', 'person');
    person.style.animationDelay = Math.min(index, 14) * 30 + 'ms';
    var pid = 'permit-' + (p.n != null ? p.n : index);

    var head = el('button', 'person-head');
    head.type = 'button';
    head.setAttribute('aria-expanded', 'false');
    head.setAttribute('aria-controls', pid);
    if (p.n != null) head.appendChild(el('span', 'num', arNum(p.n)));
    var name = el('span', 'person-name');
    name.appendChild(highlight(p.name || '', query));
    head.appendChild(name);
    var chev = el('span', 'chev');
    chev.appendChild(chevron());
    head.appendChild(chev);
    person.appendChild(head);

    var panel = el('div', 'panel');
    panel.id = pid;
    var inner = el('div', 'panel-inner');
    inner.appendChild(permitBody(p));
    var close = el('button', 'close-btn', 'إغلاق');
    close.type = 'button';
    inner.appendChild(close);
    panel.appendChild(inner);
    person.appendChild(panel);

    head.addEventListener('click', function () {
      setOpen(person, !person.classList.contains('open'));
    });
    close.addEventListener('click', function () { setOpen(person, false); });
    return person;
  }

  function paint() {
    var raw = document.getElementById('q').value;
    var q = arNorm(raw);
    var box = document.getElementById('cards');
    box.textContent = '';
    openEl = null;
    var shown = 0;
    state.permits.forEach(function (p) {
      if (q && arNorm(p.name).indexOf(q) === -1) return;
      box.appendChild(VIEW === 'under1' ? renderPermit(p, shown, q) : renderPerson(p, shown, q));
      shown++;
    });
    document.getElementById('empty').hidden = shown !== 0 || state.permits.length === 0;
    document.getElementById('count').textContent = q
      ? arNum(shown) + ' من ' + arNum(state.permits.length)
      : arNum(state.permits.length) + ' اسم';
  }

  function showTrip(trip) {
    state.trip = trip;
    var list = VIEW === 'under1'
      ? (Array.isArray(trip.underYear) ? trip.underYear : [])
      : (Array.isArray(trip.permits) ? trip.permits : []);
    state.permits = list;

    var nameEl = document.getElementById('trip-name');
    if (nameEl) nameEl.textContent = trip.title || 'تصاريح الرحلة';
    var eyebrow = document.getElementById('trip-eyebrow');
    if (eyebrow) eyebrow.textContent = trip.title || '';

    var countEl = document.getElementById('trip-count');
    if (countEl) {
      countEl.textContent = VIEW === 'under1'
        ? arNum(list.length) + ' اسم'
        : arNum(list.length) + ' معتمر';
    }

    var bits = [];
    if (trip.date) bits.push(trip.date);
    if (trip.bus) bits.push('أتوبيس ' + trip.bus);
    if (trip.note) bits.push(trip.note);
    document.getElementById('trip-meta').textContent = bits.join(' • ');

    var u1 = document.getElementById('under1-count');
    if (u1) {
      var u1n = Array.isArray(trip.underYear) ? trip.underYear.length : 0;
      u1.textContent = arNum(u1n);
      u1.hidden = u1n === 0;
    }

    document.getElementById('demo-banner').hidden = !trip.demo;

    var cardsBox = document.getElementById('cards');
    if (cardsBox) cardsBox.classList.toggle('list', VIEW !== 'under1');

    var searchWrap = document.getElementById('search-wrap') || document.querySelector('.search');
    var noList = document.getElementById('no-list');
    var emptyList = list.length === 0 && VIEW === 'under1';
    if (noList) noList.hidden = !emptyList;
    if (searchWrap) searchWrap.hidden = emptyList;

    document.getElementById('gate').hidden = true;
    document.getElementById('app').hidden = false;
    document.getElementById('q').value = '';
    paint();
  }

  function lock() {
    state.trip = null;
    state.permits = [];
    document.getElementById('cards').textContent = '';
    document.getElementById('app').hidden = true;
    document.getElementById('gate').hidden = false;
    document.getElementById('pw').value = '';
    var m = document.getElementById('msg');
    m.textContent = '';
    m.className = 'msg';
  }

  var form = document.getElementById('gate-form');
  var msg = document.getElementById('msg');
  var button = document.getElementById('go');
  var input = document.getElementById('pw');

  form.addEventListener('submit', async function (e) {
    e.preventDefault();
    var password = normalizePassword(input.value);
    if (!password) return;
    if (!window.crypto || !crypto.subtle) {
      msg.className = 'msg err';
      msg.textContent = 'المتصفح ده مش بيدعم فتح الصفحة. جرّب كروم أو سفاري.';
      return;
    }
    button.disabled = true;
    button.classList.add('busy');
    msg.className = 'msg';
    msg.textContent = 'بنجهّز التصاريح...';
    try {
      var trip = await unlock(password);
      if (trip) {
        showTrip(trip);
        msg.textContent = '';
      } else {
        msg.className = 'msg err';
        msg.textContent = 'الباسورد مش صح. راجعه وجرّب تاني.';
      }
    } catch (err) {
      msg.className = 'msg err';
      msg.textContent = 'تعذّر تحميل الصفحة. اتأكد من النت وجرّب تاني.';
    } finally {
      button.disabled = false;
      button.classList.remove('busy');
    }
  });

  document.getElementById('q').addEventListener('input', paint);
  document.getElementById('lock').addEventListener('click', lock);
})();
