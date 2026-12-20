/* Two-role permit page.
   - Pilgrim: name search over data/index.json (public names), then date of birth.
     Each person's card is its own AES-GCM blob in data/cards/<id>.json, keyed from
     PBKDF2(name + "|" + ISO birth date). No date, no card.
   - Supervisor: data/admin.json (trip table) under the supervisor password, then
     data/trips/<id>.json (that trip's permits) under the trip password.
   Nothing decrypts without the matching password or birth date. */
(function () {
  'use strict';

  var INDEX_URL = 'data/index.json';
  var ADMIN_URL = 'data/admin.json';

  /* Where the data comes from. The supervisor publishes to Firestore from the
     dashboard; the files next to this page stay as the fallback, so the site
     keeps working when the store is unreachable or has nothing in it yet. */
  var FB = {
    apiKey: 'AIzaSyA5M88cwSVYFfDF-cLzYEhE1CR5PTcK0IM',
    projectId: 'meeza-d5fe0'
  };
  var FS = 'https://firestore.googleapis.com/v1/projects/' + FB.projectId +
           '/databases/(default)/documents/';

  /* One document, read as JSON. Every document in the store holds its payload
     in a single `json` field: the store is a box for ciphertext, nothing more. */
  function fsDoc(path) {
    return fetch(FS + path + '?key=' + encodeURIComponent(FB.apiKey), { cache: 'no-store' })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (doc) {
        var f = doc && doc.fields;
        if (!f || !f.json || typeof f.json.stringValue !== 'string') return null;
        try { return JSON.parse(f.json.stringValue); } catch (e) { return null; }
      })
      .catch(function () { return null; });
  }

  function staticJson(file) {
    return fetch('data/' + file, { cache: 'no-store' }).then(function (r) {
      if (!r.ok) throw new Error('unavailable');
      return r.json();
    });
  }

  async function loadJson(file, docPath) {
    var live = await fsDoc(docPath);
    if (live) return live;
    return staticJson(file);
  }

  /* A trip's payload is big (the permit images travel inside it), so the store
     keeps it in pieces: the head says how many, the parts hold the ciphertext. */
  async function loadTripEntry(file) {
    var head = await fsDoc('trips/' + file);
    if (!head) return staticJson('trips/' + file + '.json');
    if (!head.chunks) return head;
    var parts = [];
    for (var i = 0; i < head.chunks; i++) {
      var piece = await fsDoc('trips/' + file + '/parts/' + i);
      if (typeof piece !== 'string') throw new Error('trip-part-missing');
      parts.push(piece);
    }
    return { iv: head.iv, ct: parts.join('') };
  }
  var FALLBACK_ITERATIONS = 310000;
  var MAX_TRIES = 3;
  var enc = new TextEncoder();
  var dec = new TextDecoder();

  var state = { people: null, person: null, secret: null, trips: null, trip: null,
                tripFile: null, tripKey: null, section: null, closed: false, permits: [] };
  var openEl = null;

  /* ---------- crypto ---------- */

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

  /* ---------- the supervisor's device memory (تذكرني) ---------- */
  /* The reason a person has no permit is theirs to set, not a rule in the code. */
  var WHY_UNDER_EIGHT = 'تحت السن، نسك لا تسمح بإصدار تصاريح للأطفال تحت سن ٨';

  /* The front door remembers a supervisor as the table key itself; read that
     record too, so one phone behaves the same whichever door it came through. */
  function readFrontDoorSupervisor() {
    try { var raw = localStorage.getItem('meeza.sup.remember.v1'); if (!raw) return null; var r = JSON.parse(raw); return (r && r.dataKey) ? r : null; } catch (e) { return null; }
  }

  var SUP_KEY = 'meeza.sup.v1';
  function readRememberedSupervisor() {
    try {
      var raw = localStorage.getItem(SUP_KEY);
      if (!raw) return null;
      var rec = JSON.parse(raw);
      return (rec && rec.key && typeof rec.variant === 'number') ? rec : null;
    } catch (e) { return null; }
  }
  function rememberSupervisor(rec) {
    try { localStorage.setItem(SUP_KEY, JSON.stringify(rec)); } catch (e) {}
  }
  function forgetSupervisor() {
    try { localStorage.removeItem(SUP_KEY); } catch (e) {}
  }

  async function decryptRaw(keyB64, entry) {
    var key = await crypto.subtle.importKey('raw', b64ToBytes(keyB64), { name: 'AES-GCM' }, false, ['decrypt']);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(entry.iv), tagLength: 128 }, key, b64ToBytes(entry.ct)
    );
    return JSON.parse(dec.decode(plain));
  }

  function bytesToB64(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i++) out += String.fromCharCode(bytes[i]);
    return btoa(out);
  }

  /* The raw PBKDF2 output for a password and salt: the same key the gate
     derives. A device that ticks تذكرني keeps this, never the password. */
  async function deriveKeyBytes(password, salt, iterations) {
    var base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'PBKDF2', salt: b64ToBytes(salt), iterations: iterations || FALLBACK_ITERATIONS, hash: 'SHA-256' },
      base, 256
    );
    return bytesToB64(new Uint8Array(bits));
  }

  async function importAesKey(keyB64) {
    return crypto.subtle.importKey('raw', b64ToBytes(keyB64), { name: 'AES-GCM' }, false, ['decrypt']);
  }

  async function decryptEntry(password, entry) {
    var key = await deriveKey(password, entry.salt, entry.iterations || FALLBACK_ITERATIONS);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(entry.iv), tagLength: 128 }, key, b64ToBytes(entry.ct)
    );
    return JSON.parse(dec.decode(plain));
  }

  function hasWebCrypto() {
    return !!(window.crypto && crypto.subtle);
  }

  /* ---------- text ---------- */

  var AR_DIGITS = ['٠', '١', '٢', '٣', '٤', '٥', '٦', '٧', '٨', '٩'];
  function arNum(n) {
    return String(n).replace(/[0-9]/g, function (d) { return AR_DIGITS[+d]; });
  }

  function arNorm(s) {
    return String(s == null ? '' : s).toLowerCase()
      .replace(/[\u064B-\u0652\u0670\u0640\u06D6-\u06ED]/g, '')
      .replace(/[\u0623\u0625\u0622\u0671]/g, '\u0627')
      .replace(/\u0649/g, '\u064A')
      .replace(/\u06CC/g, '\u064A')
      .replace(/\u06A9/g, '\u0643')
      .replace(/\u0629/g, '\u0647')
      .replace(/\u0624/g, '\u0648')
      .replace(/\u0626/g, '\u064A')
      .replace(/[^\p{L}\p{N}\s]/gu, ' ')
      .replace(/\s+/g, ' ')
      .trim();
  }

  function normKey(s) { return arNorm(s).replace(/\s+/g, ''); }

  /* Tolerant match: accents, hamza forms, ة/ه, ى/ي and spacing all collapse, so
     "عبد المجيد" and "عبدالمجيد" both find the same person. A run with the
     spaces dropped only counts when it starts a word and ends a word, so "منال"
     never matches "الرحمن الخولي" just because the letters sit across a gap. */
  function matchesNoSpace(name, qk) {
    if (!qk) return false;
    var words = arNorm(name).split(' ');
    var buf = '', map = [], w, c;
    for (w = 0; w < words.length; w++) {
      for (c = 0; c < words[w].length; c++) { buf += words[w][c]; map.push(w); }
    }
    var idx = buf.indexOf(qk);
    while (idx !== -1) {
      var first = map[idx], last = map[idx + qk.length - 1];
      var startsWord = idx === 0 || map[idx - 1] !== first;
      var endsWord = idx + qk.length === buf.length || map[idx + qk.length] !== last;
      if (startsWord && endsWord) return true;
      idx = buf.indexOf(qk, idx + 1);
    }
    return false;
  }

  /* Arabic-Indic digits count as digits, so a typed ٢٠٠٠ finds 2000. */
  function digitsAscii(str) {
    return String(str || '').replace(/[\u0660-\u0669]/g, function (d) { return String(d.charCodeAt(0) - 0x0660); })
      .replace(/[\u06F0-\u06F9]/g, function (d) { return String(d.charCodeAt(0) - 0x06F0); });
  }

  /* Every part of what he typed has to be in the name, in any order: «محمد
     حبيبة» finds «حبيبة محمد احمد». */
  function matches(name, q) {
    if (!q) return false;
    var n = arNorm(name);
    if (n.indexOf(q) !== -1) return true;
    if (matchesNoSpace(name, normKey(q))) return true;
    var toks = String(q).split(' ').filter(Boolean);
    if (toks.length > 1 && toks.every(function (t) { return n.indexOf(t) !== -1; })) return true;
    return false;
  }

  /* Closest matches first: the plain substring before the spacing-tolerant one. */
  function rankHits(hits, q) {
    return hits.slice().sort(function (a, b) {
      var da = arNorm(a.name).indexOf(q) === -1 ? 1 : 0;
      var db = arNorm(b.name).indexOf(q) === -1 ? 1 : 0;
      return da - db;
    });
  }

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

  /* ---------- date of birth ---------- */

  var AR_D = '٠١٢٣٤٥٦٧٨٩';
  var FA_D = '۰۱۲۳۴۵۶۷۸۹';

  function toAsciiDigits(s) {
    return String(s).replace(/[٠-٩۰-۹]/g, function (ch) {
      var i = AR_D.indexOf(ch);
      if (i === -1) i = FA_D.indexOf(ch);
      return i === -1 ? ch : String(i);
    });
  }

  function pad2(n) { return n < 10 ? '0' + n : String(n); }

  var MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو', 'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];

  function fillSelect(sel, firstLabel, items) {
    sel.textContent = '';
    var blank = el('option', null, firstLabel);
    blank.value = '';
    sel.appendChild(blank);
    items.forEach(function (item) {
      var o = el('option', null, item.label);
      o.value = String(item.value);
      sel.appendChild(o);
    });
  }

  /* Day, month and year lists. Years run from this year down past the oldest
     person on either roster, so every pilgrim can find their year. */
  function buildDatePicker() {
    var meta = state.meta || {};
    var maxYear = meta.maxYear || new Date().getFullYear();
    var minYear = meta.minYear || 1940;
    var days = [];
    for (var d = 1; d <= 31; d++) days.push({ value: d, label: arNum(d) });
    var months = MONTHS.map(function (name, i) { return { value: i + 1, label: name }; });
    var years = [];
    for (var y = maxYear; y >= minYear; y--) years.push({ value: y, label: arNum(y) });
    fillSelect(document.getElementById('dob-day'), 'يوم', days);
    fillSelect(document.getElementById('dob-month'), 'شهر', months);
    fillSelect(document.getElementById('dob-year'), 'سنة', years);
  }

  function selectedDob() {
    var d = parseInt(document.getElementById('dob-day').value, 10);
    var m = parseInt(document.getElementById('dob-month').value, 10);
    var y = parseInt(document.getElementById('dob-year').value, 10);
    if (!d || !m || !y) return null;
    var probe = new Date(Date.UTC(y, m - 1, d));
    if (probe.getUTCFullYear() !== y || probe.getUTCMonth() !== m - 1 || probe.getUTCDate() !== d) {
      return { invalid: true };
    }
    return y + '-' + pad2(m) + '-' + pad2(d);
  }

  function updateGoState() {
    var btn = document.getElementById('dob-go');
    var factor = state.person ? state.person.factor : null;
    if (factor === 'dob') {
      var v = selectedDob();
      btn.disabled = !(v && !v.invalid);
    } else if (factor === 'number') {
      btn.disabled = !document.getElementById('dob').value.trim();
    } else {
      btn.disabled = true;
    }
  }

  /* ---------- screens ---------- */

  var SCREENS = ['role', 'pilgrim', 'dob', 'card', 'admin', 'trips', 'section', 'permits'];

  function show(name) {
    SCREENS.forEach(function (s) {
      var node = document.getElementById('screen-' + s);
      if (node) node.hidden = (s !== name);
    });
  }

  /* ---------- history ----------
     One entry per step, so the phone's back button walks the flow instead of
     leaving the site. Only the role screen is the base entry: from there back
     leaves the site, as it should. */

  var currentScreen = 'role';
  var scrollMemory = {};

  function render(name) {
    if (currentScreen && currentScreen !== name) scrollMemory[currentScreen] = window.scrollY;
    if (name === 'permits') closeOpenRows();
    currentScreen = name;
    show(name);
    window.scrollTo(0, scrollMemory[name] || 0);
  }

  function push(name) {
    if (name === currentScreen) { render(name); return; }
    try { history.pushState({ screen: name }, '', location.pathname + location.search + location.hash); } catch (e) {}
    render(name);
  }

  function replace(name) {
    try { history.replaceState({ screen: name }, '', location.pathname + location.search + location.hash); } catch (e) {}
    render(name);
  }

  function closeOpenRows() {
    var open = document.querySelectorAll('#cards .person.open');
    for (var i = 0; i < open.length; i++) open[i].classList.remove('open');
    var box = document.getElementById('cards');
    if (box) box.classList.remove('dimmed');
    openEl = null;
  }

  /* How many entries back each step is, given how the flow was pushed. */
  function backSteps(from, to) {
    var path = {
      'dob>pilgrim': 1, 'card>dob': 1, 'card>pilgrim': 2, 'pilgrim>role': 1,
      'admin>role': 1, 'trips>role': 1, 'section>trips': 1, 'permits>section': 1,
      'permits>trips': 2, 'permits>role': 3
    };
    return path[from + '>' + to] || 0;
  }

  function goBackTo(target) {
    var steps = backSteps(currentScreen, target);
    if (steps > 0) history.go(-steps);
    else replace(target);
  }

  function cleanupOnShow(name) {
    if (name === 'role') {
      state.person = null;
      state.secret = null;
      document.getElementById('name').value = '';
      document.getElementById('name-results').textContent = '';
      setMsg('name-msg', '');
    }
    if (name === 'pilgrim') {
      setMsg('dob-msg', '');
      document.getElementById('dob').value = '';
    }
  }

  window.addEventListener('popstate', function (e) {
    var name = (e.state && e.state.screen) || 'role';
    cleanupOnShow(name);
    render(name);
  });

  function setMsg(id, text, isErr) {
    var node = document.getElementById(id);
    if (!node) return;
    node.textContent = text || '';
    node.className = 'msg' + (isErr ? ' err' : '');
  }

  function busy(buttonId, on) {
    var b = document.getElementById(buttonId);
    if (!b) return;
    b.disabled = on;
    b.classList.toggle('busy', on);
  }

  /* ---------- pilgrim ---------- */

  /* ---------- one trip per link ----------
     The link carries the trip id and the key; the names sit sealed in
     data/links/<trip>.json, so the server never lists anybody. */
  function linkParams() {
    var h = (location.hash || '').replace(/^#/, ''), out = {};
    h.split('&').forEach(function (kv) {
      var i = kv.indexOf('=');
      if (i > 0) out[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1));
    });
    return out;
  }

  function b64uToBytes(s) {
    s = String(s || '').replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    return b64ToBytes(s);
  }

  async function loadTripLink() {
    var p = linkParams();
    if (!p.t || !p.k) throw new Error('link-incomplete');
    /* The names file is the one thing this page must not fail on, so a dead
       first fetch gets a second try before the page gives up. */
    var raw = null;
    for (var attempt = 0; attempt < 2 && !raw; attempt++) {
      try { raw = await staticJson('links/' + p.t + '.json'); }
      catch (e) {
        if (attempt) throw e;
        await new Promise(function (r) { setTimeout(r, 900); });
      }
    }
    if (!raw) throw new Error('link-unavailable');
    if (!raw.ct || !raw.iv) throw new Error('link-missing');
    var key = await crypto.subtle.importKey('raw', b64uToBytes(p.k), { name: 'AES-GCM' }, false, ['decrypt']);
    var plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64ToBytes(raw.iv), tagLength: 128 }, key, b64ToBytes(raw.ct));
    return JSON.parse(dec.decode(plain));
  }

  function loadIndex() {
    if (state.people) return Promise.resolve(state.people);
    return loadTripLink().then(function (data) {
      state.people = (data && Array.isArray(data.people)) ? data.people : [];
      state.meta = (data && data.meta) ? data.meta : null;
      state.tripTitle = (data && data.trip && data.trip.title) ? data.trip.title : '';
      /* The link carries each section's visit time, so a person with no permit
         yet still reads when their own section visits. */
      state.tripSections = (data && data.trip && Array.isArray(data.trip.sections)) ? data.trip.sections : [];
      if (!state.pickerReady) { buildDatePicker(); state.pickerReady = true; }
      return state.people;
    });
  }

  function renderResults(q) {
    var box = document.getElementById('name-results');
    box.textContent = '';
    if (q.length < 2) {
      setMsg('name-msg', q ? 'كمّل حرف كمان.' : '');
      return;
    }
    setMsg('name-msg', 'بندوّر...');
    loadIndex().then(function (people) {
      var hits = rankHits(people.filter(function (p) { return matches(p.name, q); }), q);
      box.textContent = '';
      if (!hits.length) {
        setMsg('name-msg', 'مفيش اسم مطابق. اكتب الاسم كامل زي الباسبور، أو كلّم المشرف.', true);
        return;
      }
      setMsg('name-msg', hits.length === 1
        ? 'لقينا اسم واحد مطابق. دوس عليه.'
        : arNum(hits.length) + ' أسماء مطابقة. دوس على اسمك.');
      hits.slice(0, 15).forEach(function (p) {
        var b = el('button', 'result');
        b.type = 'button';
        /* The whole name is one element: a bare text node next to a <mark> would
           become two flex items of the row and pick up the row's gap. */
        var label = el('span', 'result-name');
        label.appendChild(highlight(p.name, q));
        b.appendChild(label);
        b.addEventListener('click', function () { pickPerson(p); });
        box.appendChild(b);
      });
      if (hits.length > 15) box.appendChild(el('p', 'fine', 'في نتايج أكتر، كمّل الاسم شوية.'));
    }).catch(function () {
      setMsg('name-msg', 'تعذّر تحميل اللستة. اتأكد من النت وجرّب تاني.', true);
    });
  }

  function triesKey(id) { return 'pm-tries-' + id; }
  function getTries(id) {
    try { return parseInt(localStorage.getItem(triesKey(id)) || '0', 10) || 0; } catch (e) { return 0; }
  }
  function setTries(id, n) {
    try { localStorage.setItem(triesKey(id), String(n)); } catch (e) {}
  }

  function dobLocked(id) { return getTries(id) >= MAX_TRIES; }

  /* ---------- designed states ---------- */

  var ICONS = {
    ticket: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 9.5V7a1.5 1.5 0 0 1 1.5-1.5h15A1.5 1.5 0 0 1 21 7v2.5a2.5 2.5 0 0 0 0 5V17a1.5 1.5 0 0 1-1.5 1.5h-15A1.5 1.5 0 0 1 3 17v-2.5a2.5 2.5 0 0 0 0-5Z"/><path d="M12 9v1.5M12 13.5V15"/></svg>',
    clock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 7.5V12l3 2"/></svg>',
    alert: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 4.5 21 20H3L12 4.5Z"/><path d="M12 10v4.2M12 17.2v.2"/></svg>',
    lock: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="4.5" y="10" width="15" height="10" rx="2.5"/><path d="M8 10V7.5a4 4 0 0 1 8 0V10"/></svg>',
    info: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="8.5"/><path d="M12 11v5M12 8v.2"/></svg>',
    check: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m5 12.5 4.5 4.5L19 7.5"/></svg>'
  };

  function stateCard(opts) {
    var box = el('div', 'state state--' + (opts.tone || 'wait'));
    var ico = el('div', 'state-ico');
    ico.innerHTML = ICONS[opts.icon] || ICONS.info;
    box.appendChild(ico);
    var body = el('div', 'state-body');
    body.appendChild(el('h2', null, opts.title));
    if (opts.line) body.appendChild(el('p', null, opts.line));
    if (opts.lines) {
      opts.lines.forEach(function (t, i) {
        body.appendChild(el('p', i === 0 ? 'reason-label' : 'reason-text', t));
      });
    }
    if (opts.action) {
      var b = el('button', 'state-action', opts.action.label);
      b.type = 'button';
      b.addEventListener('click', opts.action.onClick);
      body.appendChild(b);
    }
    box.appendChild(body);
    return box;
  }

  function setDobState(opts) {
    var box = document.getElementById('dob-state');
    if (!box) return;
    box.textContent = '';
    if (opts) box.appendChild(stateCard(opts));
  }

  function paintDobState() {
    var person = state.person;
    var form = document.getElementById('dob-form');
    var factor = person.factor || null;
    var fine = document.getElementById('dob-fine');
    setMsg('dob-msg', '');
    if (!factor) {
      form.hidden = true;
      if (fine) fine.hidden = true;
      setDobState({
        tone: 'pending', icon: 'info', title: 'التحقق مش متاح لسه',
        line: 'اسمك موجود، بس التحقق من التصريح مش متاح لسه للرحلة دي. المشرف هو اللي يقدر يفتحلك تصريحك.',
        action: { label: 'رجوع للبحث', onClick: function () { goBackTo('pilgrim'); } }
      });
      return;
    }
    if (fine) fine.hidden = false;
    var locked = dobLocked(person.id);
    form.hidden = locked;
    if (locked) {
      setDobState({
        tone: 'locked', icon: 'lock', title: 'المحاولات خلصت',
        line: 'البيانات غلطت ' + arNum(MAX_TRIES) + ' مرات. كلّم المشرف وهو يفتحلك تصريحك بنفسه.',
        action: { label: 'رجوع للبحث', onClick: function () { goBackTo('pilgrim'); } }
      });
    } else {
      setDobState(null);
    }
    updateGoState();
  }

  function pickPerson(p) {
    state.person = p;
    document.getElementById('dob-name').textContent = p.name;
    document.getElementById('dob').value = '';
    var factor = p.factor || null;
    var title = document.getElementById('dob-title');
    var dateBox = document.getElementById('dob-date');
    var numberBox = document.getElementById('dob-number-wrap');
    var hint = document.getElementById('dob-hint');
    var input = document.getElementById('dob');
    dateBox.hidden = factor !== 'dob';
    numberBox.hidden = factor !== 'number';
    if (factor === 'dob') {
      title.textContent = 'تاريخ الميلاد';
      hint.textContent = 'اختار يوم وشهر وسنة الميلاد عشان يفتح تصريحك.';
      document.getElementById('dob-day').value = '';
      document.getElementById('dob-month').value = '';
      document.getElementById('dob-year').value = '';
    } else if (factor === 'number') {
      title.textContent = 'رقم التأشيرة أو الجواز';
      hint.textContent = 'اكتب الرقم اللي في تأشيرتك أو باسبورك عشان يفتح تصريحك.';
      input.value = '';
    } else {
      title.textContent = 'مفيش تحقق لسه';
      hint.textContent = '';
    }
    updateGoState();
    paintDobState();
    push('dob');
    setTimeout(function () {
      if (factor && !dobLocked(p.id)) input.focus();
    }, 120);
  }

  async function unlockPerson(person, cands) {
    if (!cands.length) return { error: 'format' };
    var entry;
    try { entry = await loadJson('cards/' + person.id + '.json', 'cards/' + person.id); }
    catch (e) { return { error: 'unavailable' }; }
    if (!entry) return { error: 'unavailable' };
    var variants = Array.isArray(entry.variants) ? entry.variants : [entry];
    var base = arNorm(person.name);
    var attempts = [];
    variants.forEach(function (variant) {
      cands.forEach(function (secret) {
        attempts.push(decryptEntry(base + '|' + secret, variant).then(function (payload) {
          return payload;
        }).catch(function () { return null; }));
      });
    });
    var results = await Promise.all(attempts);
    for (var i = 0; i < results.length; i++) {
      if (results[i]) {
        /* Which secret worked, so the card can be re-read later without asking
           again (the countdown re-checks it the moment the barcode is due). */
        var secret = cands[i % cands.length] || null;
        return { card: results[i], secret: secret };
      }
    }
    return { error: 'wrong' };
  }

  /* A visa or passport number as the second factor: strip spaces and dashes,
     upper-case the letters. */
  function numberCandidates(raw) {
    var s = toAsciiDigits(raw).toUpperCase().replace(/[\s\-\u2013\u2014]/g, '');
    return s.length >= 5 ? [s] : [];
  }

  /* ---------- saving the card ---------- */

  function extFor(uri) {
    if (/^data:image\/png/i.test(uri)) return '.png';
    if (/^data:image\/svg\+xml/i.test(uri)) return '.svg';
    if (/^data:image\/webp/i.test(uri)) return '.webp';
    if (/^data:image\/gif/i.test(uri)) return '.gif';
    return '.jpg';
  }

  /* Name + visit date, so the file is findable in Photos or Downloads. */
  function cardFileName(p, uri) {
    var name = String(p.name || '').replace(/[\\/:*?"<>|]+/g, ' ').replace(/\s+/g, '-').replace(/^-+|-+$/g, '');
    var date = String(p.visitDate || '').trim();
    return 'تصريح-' + (name || 'معتمر') + (date ? '-' + date : '') + extFor(uri);
  }

  function dataUriToBlob(uri) {
    var m = uri.match(/^data:([^;,]+)?(;base64)?,([\s\S]*)$/);
    if (!m) return null;
    var mime = m[1] || 'application/octet-stream';
    if (m[2]) {
      var bin = atob(m[3]);
      var bytes = new Uint8Array(bin.length);
      for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
      return new Blob([bytes], { type: mime });
    }
    return new Blob([decodeURIComponent(m[3])], { type: mime });
  }

  function saveCard(button, p, uri) {
    var name = cardFileName(p, uri);
    try {
      var blob = dataUriToBlob(uri);
      if (!blob) throw new Error('no blob');
      var url = URL.createObjectURL(blob);
      var a = document.createElement('a');
      a.href = url;
      a.download = name;
      a.rel = 'noopener';
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
      button.setAttribute('data-saved', name);
      var label = button.textContent;
      button.textContent = 'تم التحميل';
      setTimeout(function () { button.textContent = label; }, 2500);
    } catch (err) {
      /* Fallback: open the image on its own so it can be saved by long-press. */
      button.setAttribute('data-saved', 'opened:' + name);
      window.open(uri, '_blank');
    }
  }

  function downloadButton(p, uri) {
    var b = el('button', 'download-btn', 'تحميل التصريح');
    b.type = 'button';
    b.addEventListener('click', function () { saveCard(b, p, uri); });
    return b;
  }

  /* ---------- the permit, framed as a travel document ---------- */

  function passField(label, value, cls) {
    var f = el('div', 'pass-field');
    f.appendChild(el('span', 'pass-label', label));
    f.appendChild(el('span', 'pass-value' + (cls ? ' ' + cls : ''), value));
    return f;
  }

  /* ---------- countdown to the barcode ---------- */

  var COUNTDOWN = { items: [], timer: null };

  /* Every visit time is Medina time (UTC+3, no daylight saving). The instants
     are stored in UTC, so the counter is right whatever the phone is set to;
     only the display uses this zone. */
  var VENUE_TZ = 'Asia/Riyadh';
  var VENUE_LABEL = 'بتوقيت المدينة المنورة';

  function fmtDate(iso) {
    try {
      return new Intl.DateTimeFormat('ar-EG-u-nu-arab', {
        timeZone: VENUE_TZ, day: 'numeric', month: 'long', year: 'numeric'
      }).format(new Date(iso));
    } catch (e) { return ''; }
  }

  function fmtTime(iso) {
    try {
      return new Intl.DateTimeFormat('ar-EG-u-nu-arab', {
        timeZone: VENUE_TZ, hour: 'numeric', minute: '2-digit'
      }).format(new Date(iso));
    } catch (e) { return ''; }
  }

  function fmtWhen(iso) {
    try {
      return new Intl.DateTimeFormat('ar-EG-u-nu-arab', {
        timeZone: VENUE_TZ, weekday: 'long', day: 'numeric', month: 'long',
        hour: 'numeric', minute: '2-digit'
      }).format(new Date(iso));
    } catch (e) { return ''; }
  }

  function two(n) { return (n < 10 ? '0' : '') + n; }

  function humanRemaining(ms) {
    var total = Math.max(0, Math.floor(ms / 1000));
    var d = Math.floor(total / 86400);
    var h = Math.floor((total % 86400) / 3600);
    var m = Math.floor((total % 3600) / 60);
    var s = total % 60;
    return (d ? arNum(d) + ' يوم ' : '') + arNum(two(h)) + ':' + arNum(two(m)) + ':' + arNum(two(s));
  }

  function paintChip(item) {
    var left = item.target - Date.now();
    item.chip.textContent = left > 0 ? humanRemaining(left) : 'دلوقتي';
    return left <= 0;
  }

  function chipCountdown(barcodeAt, onZero) {
    var chip = el('span', 'pending-chip chip--count');
    chip.appendChild(document.createTextNode('الباركود بعد '));
    var val = el('b', null, '—');
    chip.appendChild(val);
    var item = { target: new Date(barcodeAt).getTime(), chip: val, box: chip, fired: false, onZero: onZero || null };
    paintChip(item);
    COUNTDOWN.items.push(item);
    if (!COUNTDOWN.timer) COUNTDOWN.timer = setInterval(tickCountdowns, 1000);
    return chip;
  }

  function paintCountdown(item) {
    var left = item.target - Date.now();
    if (left < 0) left = 0;
    var total = Math.floor(left / 1000);
    var vals = {
      d: Math.floor(total / 86400),
      h: Math.floor((total % 86400) / 3600),
      m: Math.floor((total % 3600) / 60),
      s: total % 60
    };
    item.units.forEach(function (u) {
      var v = vals[u.key];
      u.node.textContent = arNum(u.key === 'd' ? v : two(v));
      u.cell.hidden = u.key === 'd' && v === 0;
    });
    return left <= 0;
  }

  function tickCountdowns() {
    var live = [];
    COUNTDOWN.items.forEach(function (item) {
      if (!document.body.contains(item.box)) return;
      live.push(item);
      var done = item.chip ? paintChip(item) : paintCountdown(item);
      if (done && !item.fired) {
        item.fired = true;
        if (item.onZero) item.onZero();
      }
    });
    COUNTDOWN.items = live;
    if (!live.length && COUNTDOWN.timer) { clearInterval(COUNTDOWN.timer); COUNTDOWN.timer = null; }
  }

  function countdownBlock(barcodeAt, onZero, lead) {
    var box = el('div', 'countdown');
    box.appendChild(el('p', 'countdown-lead', lead || 'الباركود هيظهر'));
    box.appendChild(el('p', 'countdown-label', 'متبقي'));
    var clock = el('div', 'clock');
    clock.setAttribute('role', 'timer');
    var units = [];
    [['d', 'يوم'], ['h', 'ساعة'], ['m', 'دقيقة'], ['s', 'ثانية']].forEach(function (u) {
      var cell = el('div', 'clock-unit');
      var num = el('b', null, '٠٠');
      cell.appendChild(num);
      cell.appendChild(el('span', null, u[1]));
      clock.appendChild(cell);
      units.push({ key: u[0], node: num, cell: cell });
    });
    box.appendChild(clock);
    var item = { target: new Date(barcodeAt).getTime(), units: units, box: box, fired: false, onZero: onZero || null };
    paintCountdown(item);
    COUNTDOWN.items.push(item);
    if (!COUNTDOWN.timer) COUNTDOWN.timer = setInterval(tickCountdowns, 1000);
    return box;
  }

  function barcodeDue(p) {
    return !!(p.barcodeAt && new Date(p.barcodeAt).getTime() > Date.now());
  }

  /* The barcode is due: re-read this person's card and draw whatever is there
     now, so the permit appears by itself without a reload. */
  async function refreshCard() {
    var person = state.person;
    if (!person || !state.secret) return;
    try {
      var entry = await loadJson('cards/' + person.id + '.json', 'cards/' + person.id);
      if (!entry) return;
      var variants = Array.isArray(entry.variants) ? entry.variants : [entry];
      for (var i = 0; i < variants.length; i++) {
        try {
          var payload = await decryptEntry(arNorm(person.name) + '|' + state.secret, variants[i]);
          showCard(payload);
          return;
        } catch (e) { /* try the next variant */ }
      }
    } catch (e) { /* offline: leave the card as it is */ }
  }

  /* Same idea on the supervisor's side: re-read the trip and repaint the list. */
  async function refreshTripSection() {
    if (!state.tripFile || !state.tripKey || !state.section) return;
    try {
      var entry = await loadTripEntry(state.tripFile);
      var data = await decryptRaw(state.tripKey, entry);
      state.trip = data;
      var sec = (data.sections || []).filter(function (s) { return s.key === state.section.key; })[0];
      if (sec) { showSection(sec); render('permits'); }
    } catch (e) { /* leave the list as it is */ }
  }

  function passMarkup(p) {
    var img = p.barcode && (p.barcode.img || p.barcode.image);
    /* A section can visit on a different day from the trip's first day, so the
       card reads the visit time from the section when there is one. */
    var visitDate = p.visitAt ? fmtDate(p.visitAt) : (p.tripDate || '');
    /* Someone with no booking at all has no permit time to show. */
    var noBooking = !!p.noBooking;
    var visitTime = noBooking ? '' : (p.visitAt ? fmtTime(p.visitAt) : (p.slot || ''));
    var wrap = el('article', 'pass');

    var top = el('div', 'pass-top');
    top.appendChild(el('span', 'pass-brand', 'Athar-Rawda'));
    top.appendChild(el('span', 'pass-kind', 'تصريح الروضة'));
    wrap.appendChild(top);

    var head = el('div', 'pass-head');
    head.appendChild(el('h2', 'pass-title', p.tripTitle || 'تصريح'));
    var sub = [];
    if (visitDate) sub.push(visitDate);
    if (p.sectionTitle) sub.push(p.sectionTitle);
    if (sub.length) head.appendChild(el('p', 'pass-sub', sub.join(' • ')));
    wrap.appendChild(head);

    wrap.appendChild(el('div', 'pass-perf'));

    if (noBooking) {
      var none = el('div', 'pass-done pass-done--none');
      none.appendChild(el('strong', null, 'ليس لديهم تصريح'));
      none.appendChild(el('span', 'pass-done-label', 'السبب'));
      none.appendChild(el('span', 'pass-done-why', p.noBookingReason || WHY_UNDER_EIGHT));
      wrap.appendChild(none);
      wrap.appendChild(el('div', 'pass-perf'));
    } else if (p.closed) {
      var done = el('div', 'pass-done');
      done.appendChild(el('strong', null, 'اكتملت الزيارة'));
      done.appendChild(el('span', null, 'الزيارة خلصت، والتصريح مقفول.'));
      wrap.appendChild(done);
      wrap.appendChild(el('div', 'pass-perf'));
    } else if (img) {
      /* The card is the barcode and nothing else: no counter, no waiting. The
         countdown belongs to the waiting card, for someone with no permit. */
      var shot = el('div', 'pass-shot');
      var im = el('img');
      im.src = img;
      im.alt = 'تصريح ' + (p.name || '');
      im.loading = 'lazy';
      im.decoding = 'async';
      shot.appendChild(im);
      wrap.appendChild(shot);
      wrap.appendChild(el('div', 'pass-perf'));
    } else if (barcodeDue(p)) {
      wrap.appendChild(countdownBlock(p.barcodeAt, p.onBarcodeDue || refreshCard));
      wrap.appendChild(el('div', 'pass-perf'));
    }

    var foot = el('div', 'pass-foot');
    foot.appendChild(el('div', 'pass-field pass-field--name'));
    foot.lastChild.appendChild(el('span', 'pass-label', 'الاسم'));
    foot.lastChild.appendChild(el('span', 'pass-name', p.name || ''));
    if (visitDate) foot.appendChild(passField('تاريخ الزيارة', visitDate));
    if (p.permit_no) foot.appendChild(passField('رقم التصريح', p.permit_no, 'pass-no'));
    if (visitTime) foot.appendChild(passField('ميعاد الزيارة', visitTime));
    if (p.dob) foot.appendChild(passField('تاريخ الميلاد', arDate(p.dob)));
    if (p.pending && p.permitName) foot.appendChild(passField('الاسم على التصريح', p.permitName));
    if (p.group) foot.appendChild(passField('المجموعة', p.group));
    if (p.note) foot.appendChild(passField('ملاحظة', p.note));
    wrap.appendChild(foot);

    if (noBooking) {
      /* Nothing to download and nothing to wait for. */
    } else if (p.closed) {
      var closedActions = el('div', 'pass-actions');
      closedActions.appendChild(el('p', 'pass-note', 'مفيش تحميل بعد الزيارة. لو محتاج إثبات إنك حضرت، كلّم المشرف.'));
      wrap.appendChild(closedActions);
    } else if (img) {
      var actions = el('div', 'pass-actions');
      actions.appendChild(downloadButton(p, img));
      wrap.appendChild(actions);
    } else if (barcodeDue(p)) {
      /* No explanatory line under the counter. */
    } else if (p.barcodeAt) {
      var late = el('div', 'pass-actions');
      late.appendChild(el('p', 'pass-note', 'الميعاد جه، والباركود لسه مجاش. اعمل ريفريش، ولو لسه مش ظاهر كلّم المشرف.'));
      wrap.appendChild(late);
    } else {
      var wait = el('div', 'pass-actions');
      wait.appendChild(el('p', 'pass-note', 'الباركود بيظهر قبل الميعاد بساعتين.'));
      wrap.appendChild(wait);
    }
    return wrap;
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

  function keepInView(head) {
    setTimeout(function () {
      var bar = document.querySelector('#screen-permits .appbar');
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
      var list = document.getElementById('cards');
      if (list) list.classList.add('dimmed');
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
      var list2 = document.getElementById('cards');
      if (list2 && !openEl) list2.classList.remove('dimmed');
    }
    keepInView(head);
  }

  function renderPerson(p, index, query) {
    /* A closed section keeps its names for the supervisor but opens no card. */
    if (state.closed) {
      var doneRow = el('div', 'person person--done');
      var doneHead = el('div', 'person-head');
      if (p.n != null) doneHead.appendChild(el('span', 'num', arNum(p.n)));
      var doneName = el('span', 'person-name');
      doneName.appendChild(highlight(p.name || '', query));
      doneHead.appendChild(doneName);
      doneHead.appendChild(el('span', 'pending-chip chip--done', 'اكتملت الزيارة'));
      doneRow.appendChild(doneHead);
      return doneRow;
    }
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
    if (p.noBooking) {
      name.appendChild(el('span', 'pending-chip chip--none', 'ليس لديهم تصريح'));
    } else if (p.pending) {
      name.appendChild(el('span', 'pending-chip', 'تأكيد الاسم'));
    } else if (!p.hasPermit) {
      var sec = state.section || {};
      name.appendChild(sec.barcodeAt && new Date(sec.barcodeAt).getTime() > Date.now()
        ? chipCountdown(sec.barcodeAt, refreshTripSection)
        : el('span', 'pending-chip', 'مؤكد ومستني الباركود'));
    }
    head.appendChild(name);
    var chev = el('span', 'chev');
    chev.appendChild(chevron());
    head.appendChild(chev);
    person.appendChild(head);

    var panel = el('div', 'panel');
    panel.id = pid;
    var inner = el('div', 'panel-inner');
    var passData = {};
    for (var k in p) if (Object.prototype.hasOwnProperty.call(p, k)) passData[k] = p[k];
    if (!passData.tripTitle) passData.tripTitle = (state.trip && state.trip.title) || '';
    if (!passData.tripDate) passData.tripDate = (state.trip && state.trip.date) || '';
    if (!passData.sectionTitle) passData.sectionTitle = (state.section && state.section.title) || '';
    if (!passData.barcodeAt) passData.barcodeAt = (state.section && state.section.barcodeAt) || '';
    if (!passData.visitAt) passData.visitAt = (state.section && state.section.visitAt) || '';
    passData.onBarcodeDue = refreshTripSection;
    inner.appendChild(passMarkup(passData));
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

  function paintPermits() {
    var raw = document.getElementById('q').value;
    var q = arNorm(raw);
    var box = document.getElementById('cards');
    box.textContent = '';
    openEl = null;
    var shown = 0;
    state.permits.forEach(function (p) {
      if (q && !matches(p.name || '', q)) return;
      box.appendChild(renderPerson(p, shown, q));
      shown++;
    });
    var emptyNode = document.getElementById('empty');
    emptyNode.textContent = state.emptyMsg || 'مفيش اسم مطابق. جرّب تكتب جزء من الاسم بس.';
    emptyNode.hidden = shown !== 0;
    document.getElementById('count').textContent = q
      ? arNum(shown) + ' من ' + arNum(state.permits.length)
      : arNum(state.permits.length) + ' معتمر';
  }

  /* ---------- supervisor ---------- */

  /* Newest trip first: the one being served now is the one a supervisor opens
     first, and the finished ones stay below it. The id carries the day and the
     month (t-20-12), which sorts where the Arabic date string cannot. */
  function tripOrder(trip) {
    var m = /^t-(\d{1,2})-(\d{1,2})/.exec(String(trip && trip.id || ''));
    if (!m) return 0;
    return (+m[2]) * 100 + (+m[1]);
  }

  /* Every date on this screen reads the same way: an Arabic month and
     Arabic-Indic digits, so a trip stored as 2026-12-20 and one stored as
     14 ديسمبر 2026 look alike. */
  var AR_MONTHS = ['يناير', 'فبراير', 'مارس', 'أبريل', 'مايو', 'يونيو',
                   'يوليو', 'أغسطس', 'سبتمبر', 'أكتوبر', 'نوفمبر', 'ديسمبر'];
  function arDate(s) {
    s = String(s == null ? '' : s).trim();
    var m = /^(\d{4})-(\d{1,2})-(\d{1,2})$/.exec(s);
    if (m) return arNum(+m[3]) + ' ' + AR_MONTHS[+m[2] - 1] + ' ' + arNum(+m[1]);
    return arNum(s);
  }

  function renderTrips(trips) {
    var box = document.getElementById('trip-list');
    box.textContent = '';
    trips = (trips || []).slice().sort(function (a, b) { return tripOrder(b) - tripOrder(a); });
    if (!trips.length) {
      box.appendChild(el('p', 'fine', 'مفيش رحلات متسجلة.'));
      return;
    }
    trips.forEach(function (trip) {
      var row = el('button', 'trip-row');
      row.type = 'button';
      var text = el('span', 'trip-text');
      var name = el('strong', null, arNum(trip.title || 'رحلة'));
      name.title = arNum(trip.title || 'رحلة');
      text.appendChild(name);
      /* One line, always the same shape: the date, then the head count, then -
         only for a trip nothing has been uploaded to yet - the plain note. */
      var bits = [arDate(trip.date)];
      if (trip.count) bits.push(arNum(trip.count) + ' معتمر');
      if (!trip.permits) bits.push('لسه من غير تصاريح');
      text.appendChild(el('small', null, bits.join(' • ')));
      /* When the trip visits. The time lives on each section, so a trip whose
         women and men visit at different hours says both. */
      var whens = (trip.sections || []).filter(function (sec) { return sec && sec.visitAt && !sec.closed; });
      if (whens.length) {
        var first = new Date(whens[0].visitAt).getTime();
        var same = whens.every(function (w) { return new Date(w.visitAt).getTime() === first; });
        var when = same
          ? fmtWhen(whens[0].visitAt)
          : whens.map(function (w) { return (w.title || '') + ' ' + fmtWhen(w.visitAt); }).join(' · ');
        text.appendChild(el('span', 'trip-when', 'الزيارة: ' + when));
      }
      row.appendChild(text);
      row.appendChild(el('span', 'trip-arrow', '‹'));
      row.addEventListener('click', function () { chooseTrip(trip); });
      box.appendChild(row);
    });
  }

  /* The supervisor password already opened admin.json, and the trip's own key
     travelled with it, so a tap opens the trip: no second password. */
  async function chooseTrip(trip) {
    if (!trip || !trip.file) return;
    setMsg('trips-msg', 'بنفتح التصاريح...');
    try {
      var entry = await loadTripEntry(trip.file);
      var data = await decryptRaw(trip.key, entry);
      state.tripFile = trip.file;
      state.tripKey = trip.key;
      setMsg('trips-msg', '');
      state.closed = false;
      state.trip = data;
      renderSections(data);
      push('section');
    } catch (err) {
      setMsg('trips-msg', 'تعذّر فتح التصاريح. اتأكد من النت وجرّب تاني.', true);
    }
  }

  /* After the trip password: the section choice (نساء / رجال). */
  function renderSections(trip) {
    var box = document.getElementById('section-list');
    box.textContent = '';
    var sections = Array.isArray(trip.sections) ? trip.sections : [];
    document.getElementById('section-lead').textContent = arNum(trip.title || '') + ' — اختار القسم.';
    sections.forEach(function (sec) {
      var all = Array.isArray(sec.permits) ? sec.permits : [];
      var withPermit = all.filter(function (p) { return p.hasPermit; }).length;
      var b = el('button', 'role-btn' + (sec.closed ? ' role-btn--closed' : ''));
      b.type = 'button';
      b.appendChild(sec.closed
        ? el('span', 'role-ico role-ico--done', '\u2713')
        : el('span', 'role-ico', arNum(all.length)));
      var text = el('span', 'role-txt');
      text.appendChild(el('strong', null, sec.title || sec.key));
      /* The badge carries how many people the section holds; the line under the
         name says the state only, and never repeats the number. */
      text.appendChild(el('small', null, sec.closed
        ? 'اكتملت الزيارة — التصاريح مقفولة'
        : (withPermit === 0 ? 'لسه من غير تصريح' : arNum(withPermit) + ' تصريح')));
      b.appendChild(text);
      b.addEventListener('click', function () { showSection(sec); push('permits'); });
      box.appendChild(b);
    });
  }

  function statChip(label, value, gold) {
    var chip = el('span', 'stat' + (gold ? ' stat--gold' : ''));
    chip.appendChild(el('b', null, arNum(value)));
    chip.appendChild(el('span', null, label));
    return chip;
  }

  function showSection(sec) {
    state.section = sec;
    var all = Array.isArray(sec.permits) ? sec.permits : [];
    var withPermit = all.filter(function (p) { return p.hasPermit; });
    var pendingCount = all.filter(function (p) { return p.pending; }).length;
    /* Every name in the section is listed, permit or not: the row carries its
       own state (countdown, pending, or no permit yet). Empty only when the
       section really has no names. */
    state.permits = all;
    state.emptyMsg = all.length
      ? 'مفيش اسم مطابق. جرّب تكتب جزء من الاسم بس.'
      : 'مفيش أسماء في قسم ' + (sec.title || '') + ' لسه.';

    state.closed = !!sec.closed;
    document.getElementById('closed-banner').hidden = !state.closed;
    document.getElementById('section-name').textContent = (state.trip && state.trip.date)
      ? (sec.title || '') + ' • ' + arDate(state.trip.date) + (state.closed ? ' • اكتملت الزيارة' : '')
      : 'لوحة المشرف — ' + (sec.title || '');
    document.getElementById('trip-name').textContent = state.trip ? arNum(state.trip.title || 'تصاريح الرحلة') : 'تصاريح الرحلة';

    var stats = document.getElementById('stats');
    stats.textContent = '';
    stats.appendChild(statChip('تصريح', withPermit.length));
    stats.appendChild(statChip('اسم في القسم', all.length));
    if (pendingCount) stats.appendChild(statChip('محتاج تأكيد', pendingCount, true));
    var noBookingCount = all.filter(function (p) { return p.noBooking; }).length;
    if (noBookingCount) stats.appendChild(statChip('ليس لديهم تصريح', noBookingCount));
    var missing = all.length - withPermit.length - pendingCount - noBookingCount;
    if (missing > 0) stats.appendChild(statChip('مستني الباركود', missing));

    document.getElementById('demo-banner').hidden = !(state.trip && state.trip.demo);
    document.getElementById('q').value = '';
    paintPermits();
  }
  /* ---------- events ---------- */

  function backTo(target) {
    if (target === 'trips' && !state.trips) target = 'role';
    /* خروج means signed out: the device forgets the supervisor too. */
    if (target === 'role') { forgetSupervisor(); state.trips = null; }
    goBackTo(target);
  }

  Array.prototype.forEach.call(document.querySelectorAll('[data-back]'), function (b) {
    b.addEventListener('click', function () { backTo(b.getAttribute('data-back')); });
  });

  /* The supervisor's way in is in the open on this page: the same door as the
     front page's مشرف card, so the password is the gate, not the hiding. */
  var supDoor = document.getElementById('sup-door');
  if (supDoor) supDoor.addEventListener('click', function () {
    /* The supervisor's list is the front door's own list - one screen, not a
       copy - so this door leads there, with the link kept for the way back. */
    location.href = 'index.html?super=1' + (location.hash || '');
  });

  document.getElementById('role-pilgrim').addEventListener('click', function () {
    push('pilgrim');
    setTimeout(function () { document.getElementById('name').focus(); }, 120);
    loadIndex().catch(function () {});
  });

  document.getElementById('role-admin').addEventListener('click', async function () {
    /* Signed in on this visit: no second ask. A device that ticked تذكرني goes
       straight to the trip table using the key it kept, not the password. */
    if (state.trips) { push('trips'); return; }
    var front = readFrontDoorSupervisor();
    if (front) {
      busy('admin-go', true);
      var sealed = null, table = null;
      try {
        sealed = await fsDoc('meta/adminData');
        if (sealed) { var payload = await decryptRaw(front.dataKey, sealed); table = (payload && Array.isArray(payload.trips)) ? payload.trips : null; }
      } catch (err) { table = null; }
      busy('admin-go', false);
      if (table) { state.trips = table; renderTrips(state.trips); push('trips'); return; }
      try { localStorage.removeItem('meeza.sup.remember.v1'); } catch (e) {}
    }
    var saved = readRememberedSupervisor();
    if (saved) {
      busy('admin-go', true);
      var opened = null;
      try { opened = await openAdminWithKey(saved); } catch (err) { opened = null; }
      busy('admin-go', false);
      if (opened) { state.trips = opened.trips; renderTrips(state.trips); push('trips'); return; }
      forgetSupervisor();
    }
    document.getElementById('admin-pw').value = '';
    setMsg('admin-msg', '');
    push('admin');
    setTimeout(function () { document.getElementById('admin-pw').focus(); }, 120);
  });

  var nameInput = document.getElementById('name');
  var debounce = null;
  nameInput.addEventListener('input', function () {
    clearTimeout(debounce);
    var q = arNorm(digitsAscii(nameInput.value));
    debounce = setTimeout(function () { renderResults(q); }, 180);
  });

  document.getElementById('name-form').addEventListener('submit', function (e) {
    e.preventDefault();
    clearTimeout(debounce);
    renderResults(arNorm(digitsAscii(nameInput.value)));
  });

  document.getElementById('dob-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    var person = state.person;
    if (!person) return;
    if (dobLocked(person.id)) { paintDobState(); return; }
    if (!hasWebCrypto()) {
      setMsg('dob-msg', 'المتصفح ده مش بيدعم فتح الصفحة. جرّب كروم أو سفاري.', true);
      return;
    }
    var secrets;
    if (person.factor === 'dob') {
      var picked = selectedDob();
      if (!picked) { setMsg('dob-msg', 'اختار اليوم والشهر والسنة الأول.', true); return; }
      if (picked.invalid) { setMsg('dob-msg', 'التاريخ ده مش موجود في الشهر ده. راجع اليوم والشهر.', true); return; }
      secrets = [picked];
    } else {
      secrets = numberCandidates(document.getElementById('dob').value);
      if (!secrets.length) { setMsg('dob-msg', 'اكتب الرقم كامل الأول.', true); return; }
    }
    busy('dob-go', true);
    setMsg('dob-msg', 'بنتأكد من البيانات...');
    try {
      var result = await unlockPerson(person, secrets);
      if (result.card) {
        setTries(person.id, 0);
        state.secret = result.secret;
        showCard(result.card);
      } else if (result.error === 'format') {
        setMsg('dob-msg', 'البيانات مش مكتملة. راجعها وجرّب تاني.', true);
      } else if (result.error === 'unavailable') {
        setMsg('dob-msg', 'تعذّر تحميل التصريح. اتأكد من النت وجرّب تاني.', true);
      } else {
        var n = getTries(person.id) + 1;
        setTries(person.id, n);
        if (n >= MAX_TRIES) {
          paintDobState();
        } else {
          var left = MAX_TRIES - n;
          setMsg('dob-msg', (person.factor === 'dob' ? 'التاريخ مش مطابق.' : 'الرقم مش مطابق.')
            + ' فاضل ' + arNum(left) + ' محاولة، وبعدها كلّم المشرف.', true);
        }
      }
    } catch (err) {
      setMsg('dob-msg', 'حصلت مشكلة. جرّب تاني.', true);
    } finally {
      busy('dob-go', false);
    }
  });

  function showCard(payload) {
    var hasPermit = payload.hasPermit !== false;
    var pending = !hasPermit && !!payload.pendingPermit;
    var box = document.getElementById('card-body');
    box.textContent = '';
    /* No barcode yet, but the visit has a time: the pass frame holds a live
       countdown instead of an empty slot. */
    var counting = !payload.closed && !pending && !payload.noBooking && barcodeDue(payload);

    /* Someone with no permit for another reason (a visit inside the last year,
       say) gets the plain statement and nothing that suggests there is a
       barcode to wait for or to download. */
    if (payload.noBooking && !payload.closed) {
      if (payload.name) box.appendChild(el('p', 'state-name', payload.name));
      box.appendChild(stateCard({
        tone: 'pending', icon: 'info', title: 'ليس لديهم تصريح',
        lines: ['السبب', payload.noBookingReason || WHY_UNDER_EIGHT],
        action: { label: 'رجوع للبحث', onClick: function () { goBackTo('pilgrim'); } }
      }));
    } else if (payload.closed || hasPermit || counting) {
      if (payload.demo) box.appendChild(el('p', 'pass-demo', 'نسخة تجريبية: البيانات وهمية للاختبار فقط، مش تصاريح حقيقية.'));
      box.appendChild(passMarkup(payload));
      if (payload.closed) {
        box.appendChild(el('p', 'pass-note', 'الزيارة خلصت، والتصريح مقفول.'));
      } else if (!counting) {
        box.appendChild(el('p', 'pass-note', 'صوّر الشاشة أو حمّل التصريح، عشان يفضل معاك حتى من غير نت.'));
      }
    } else {
      if (payload.name) box.appendChild(el('p', 'state-name', payload.name));
      /* No permit yet, so no permit time: the visit time of this person's own
         section is still true and worth showing. */
      var ownVisit = '';
      if (!payload.visitAt && state.person) {
        (state.tripSections || []).forEach(function (sec) {
          if (sec && sec.key === state.person.section && sec.visitAt) ownVisit = sec.visitAt;
        });
      }
      box.appendChild(stateCard({
        tone: pending ? 'pending' : 'wait',
        icon: pending ? 'clock' : 'ticket',
        title: pending ? 'تصريحك محتاج تأكيد' : 'تصريحك لسه مجاش',
        lines: (ownVisit || payload.visitAt) ? ['ميعاد الزيارة', fmtWhen(ownVisit || payload.visitAt)] : null,
        line: pending
          ? 'اسمك موجود في ' + (payload.tripTitle || 'الرحلة') + '، والمشرف بيتأكد من الاسم على التصريح قبل ميعاد الزيارة.'
          : 'اسمك موجود في ' + (payload.tripTitle || 'الرحلة') + '، بس التصريح لسه مجاش. كلّم المشرف قبل ميعاد الزيارة.',
        action: { label: 'رجوع للبحث', onClick: function () { goBackTo('pilgrim'); } }
      }));
    }
    push('card');
  }
  async function fetchAdminVariants() {
    var entry = await loadJson('admin.json', 'meta/admin');
    if (!entry) throw new Error('admin-unavailable');
    return Array.isArray(entry.variants) ? entry.variants : [entry];
  }

  /* The trip table is sealed once with a key of its own, and each supervisor
     password opens that key. So a publish from the dashboard never needs the
     other supervisor's password. Older files sealed the table itself with the
     password; both shapes read here. */
  async function adminTableFrom(data) {
    if (data && Array.isArray(data.trips)) return data.trips;
    if (data && data.key) {
      var sealed = await fsDoc('meta/adminData');
      if (!sealed) return null;
      var payload = await decryptRaw(data.key, sealed);
      return (payload && Array.isArray(payload.trips)) ? payload.trips : null;
    }
    return null;
  }

  /* Try every supervisor password the table was sealed with; each opens the
     same trip table, so there is no second tier behind the gate. */
  async function openAdminWithPassword(pw) {
    var variants = await fetchAdminVariants();
    for (var i = 0; i < variants.length; i++) {
      try {
        var data = await decryptEntry(pw, variants[i]);
        var key = await deriveKeyBytes(pw, variants[i].salt, variants[i].iterations);
        var table = await adminTableFrom(data);
        if (!table) continue;
        return { trips: table, rec: { variant: i, key: key } };
      } catch (e) { /* next password */ }
    }
    return null;
  }

  async function openAdminWithKey(rec) {
    var variants = await fetchAdminVariants();
    var entry = variants[rec.variant];
    if (!entry) return null;
    try {
      var key = await importAesKey(rec.key);
      var plain = await crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: b64ToBytes(entry.iv), tagLength: 128 }, key, b64ToBytes(entry.ct)
      );
      var data = JSON.parse(dec.decode(plain));
      var table = await adminTableFrom(data);
      return table ? { trips: table } : null;
    } catch (e) { return null; }
  }

  document.getElementById('admin-form').addEventListener('submit', async function (e) {
    e.preventDefault();
    if (!hasWebCrypto()) {
      setMsg('admin-msg', 'المتصفح ده مش بيدعم فتح الصفحة. جرّب كروم أو سفاري.', true);
      return;
    }
    var pw = normalizePassword(document.getElementById('admin-pw').value);
    if (!pw) return;
    busy('admin-go', true);
    setMsg('admin-msg', 'بنجهّز الرحلات...');
    try {
      var opened = await openAdminWithPassword(pw);
      if (!opened) { setMsg('admin-msg', 'الباسورد مش صح. راجعه وجرّب تاني.', true); return; }
      state.trips = opened.trips;
      if (document.getElementById('admin-remember').checked) rememberSupervisor(opened.rec);
      else forgetSupervisor();
      renderTrips(state.trips);
      document.getElementById('admin-pw').value = '';
      setMsg('admin-msg', '');
      replace('trips');
    } catch (err) {
      setMsg('admin-msg', 'تعذّر فتح التصاريح. اتأكد من النت وجرّب تاني.', true);
    } finally {
      busy('admin-go', false);
    }
  });

  ['dob-day', 'dob-month', 'dob-year'].forEach(function (id) {
    document.getElementById(id).addEventListener('change', updateGoState);
  });
  document.getElementById('dob').addEventListener('input', updateGoState);

  buildDatePicker();
  state.pickerReady = true;

  document.getElementById('q').addEventListener('input', paintPermits);

  document.getElementById('lock').addEventListener('click', function () {
    state.trip = null;
    state.section = null;
    state.closed = false;
    state.tripFile = null;
    state.tripKey = null;
    state.person = null;
    state.secret = null;
    state.permits = [];
    document.getElementById('cards').textContent = '';
    state.closed = false;
    setMsg('trips-msg', '');
    forgetSupervisor();
    goBackTo('role');
  });

  replace('role');

  /* A supervisor opens this page from the front page's مشرف card, on the
     password screen (?super=1). The role screen is hidden on this page, so
     every way back leads to the front page rather than a hidden screen. */
  var SUPER_ENTRY = window.MEEZA_SUPER === true || /(^|[?&])super=1(&|$)/.test(location.search);
  /* On a page whose role screen is hidden (this trip link), there is no role
     screen to go back to, so every exit leads to the front door. */
  var ROLE_HIDDEN = (function () {
    var r = document.getElementById('screen-role');
    return !!r && getComputedStyle(r).display === 'none';
  })();
  if (SUPER_ENTRY || ROLE_HIDDEN) {
    Array.prototype.forEach.call(document.querySelectorAll('[data-back="role"]'), function (b) {
      b.addEventListener('click', function () { location.href = 'index.html'; });
    });
    var lockBtn = document.getElementById('lock');
    if (lockBtn) lockBtn.addEventListener('click', function () { location.href = 'index.html'; });
  }

  /* Straight to the work: the name search for a pilgrim, the password for a
     supervisor. This page is one trip, not the front door. */
  (function openEntry() {
    /* This one link is shared: a pilgrim gets the name step, a phone that is a
       remembered supervisor gets the supervisor's own list - the same list and
       the same rows as supervisor.html, because it is the same code. */
    var isSuperDevice = !SUPER_ENTRY && !!(readRememberedSupervisor() || readFrontDoorSupervisor());
    if (SUPER_ENTRY || isSuperDevice) {
      /* A supervisor's list lives in the front door's design, so this phone
         goes there instead of growing a second list of its own. */
      location.replace('index.html?super=1' + (location.hash || ''));
      return;
    }
    var b = document.getElementById('role-pilgrim');
    if (b) b.click();
  })();

  /* Warm the names list. The trip's name never prints here: anyone from any
     trip can open this screen, so the page says nothing about which trip the
     link belongs to until a person's own card opens. Only a broken link says
     something, and it says it without the trip. */
  loadIndex().then(function () {
    /* nothing to print */
  }).catch(function (e) {
    var el = document.getElementById('link-note');
    var why = String(e && e.message || e);
    if (el) {
      el.textContent = (why === 'link-incomplete' || why === 'link-missing')
        ? 'اللينك مش مكتمل'
        : 'تعذّر فتح اللينك، جرّب تحديث الصفحة';
    }
  });
})();
