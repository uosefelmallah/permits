/* Reading a Nusuk permit screenshot.
 *
 * The dashboard drops the screenshot on a canvas and this file does the reading:
 *
 *   1. find the white permit card inside the phone screenshot (the status bar,
 *      the app header, the close button and the page dots are outside it),
 *   2. crop to that card, so what gets published is the card and nothing else:
 *      the date and time line, the QR, the permit number, the name line and the
 *      "كن قريبًا من زيارة الروضة الشريفة" line,
 *   3. decode the QR inside the crop — permit number and the visit window,
 *   4. OCR the crop and pick the name line out of it.
 *
 * It is one file so the same code runs in the dashboard and in a local test
 * page; nothing here touches the network or the DOM beyond a canvas.
 */
(function (root) {
  'use strict';

  /* ---------- Arabic text helpers (card ids are hashed from these) ---------- */

  function arNorm(s) {
    return String(s == null ? '' : s).toLowerCase()
      .replace(/[\u064B-\u0652\u0670\u0640\u06D6-\u06ED]/g, '')
      .replace(/[\u0623\u0625\u0622\u0671]/g, '\u0627')
      .replace(/\u0649/g, '\u064A').replace(/\u06CC/g, '\u064A').replace(/\u06A9/g, '\u0643')
      .replace(/\u0629/g, '\u0647').replace(/\u0624/g, '\u0648').replace(/\u0626/g, '\u064A')
      .replace(/[^\p{L}\p{N}\s]/gu, ' ').replace(/\s+/g, ' ').trim();
  }
  function nk(s) { return arNorm(s).replace(/\s+/g, ''); }

  function lev(a, b) {
    var m = a.length, n = b.length;
    if (!m) return n; if (!n) return m;
    var prev = Array.from({ length: n + 1 }, function (_, i) { return i; }), cur = new Array(n + 1);
    for (var i = 1; i <= m; i++) {
      cur[0] = i;
      for (var j = 1; j <= n; j++) cur[j] = Math.min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
      var t = prev; prev = cur; cur = t;
    }
    return prev[n];
  }
  function ratio(a, b) { return 1 - lev(a, b) / Math.max(a.length || 1, b.length || 1); }

  /* ---------- the QR payload ---------- */

  /* 1162118057AF202612150820202612150840… = number + visit start + visit end. */
  function parseQr(text) {
    var m = /^(\d{6,14})AF(\d{12})(\d{12})/.exec(text || '');
    if (!m) return null;
    function stamp(s) {
      return s.slice(0, 4) + '-' + s.slice(4, 6) + '-' + s.slice(6, 8) + 'T' + s.slice(8, 10) + ':' + s.slice(10, 12) + ':00+03:00';
    }
    return { permit_no: m[1], visitStart: stamp(m[2]), visitEnd: stamp(m[3]) };
  }

  /* ---------- the name line out of the OCR text ---------- */

  /* Lines on the card that are never the name: the date row, the note at the
     bottom, the app's own wording. */
  var NOT_A_NAME = /الروضة|الشريفة|اقترب|زيارتك|موعد|ديسمبر|يناير|فبراير|مارس|أبريل|ابريل|مايو|يونيو|يوليو|أغسطس|اغسطس|سبتمبر|أكتوبر|اكتوبر|نوفمبر|تصريح|الدخول|نسك|Nusuk/i;

  function nameFromOcr(text, names) {
    var lines = String(text || '').split('\n').map(function (l) { return l.trim(); }).filter(Boolean);
    var best = '', bestScore = -1;
    lines.forEach(function (l) {
      var letters = (l.match(/[\u0621-\u064A]/g) || []).length;
      var digits = (l.match(/[0-9]/g) || []).length;
      if (letters < 6 || digits > 2) return;
      if (NOT_A_NAME.test(l)) return;
      var words = l.split(/\s+/).length;
      var sentencey = /[.،؟!:;]/.test(l) || words > 6 || words < 2;
      var score;
      if (names && names.length) {
        var top = 0;
        names.forEach(function (nm) { var sc = ratio(nk(l), nk(nm)); if (sc > top) top = sc; });
        score = top * 10 - (sentencey ? 4 : 0);
      } else {
        score = (sentencey ? 0 : 10) + Math.min(letters, 30) / 10;
      }
      if (score > bestScore) { bestScore = score; best = l; }
    });
    return cleanName(best);
  }

  function cleanName(text) {
    return String(text || '').replace(/\s+/g, ' ').replace(/^[0-9\s:.,\-|]+/, '').replace(/[0-9|]+$/, '').trim();
  }

  function scoreName(text, names) {
    var t = nk(text);
    if (!t || !names || !names.length) return 0;
    var top = 0;
    names.forEach(function (nm) { var sc = ratio(t, nk(nm)); if (sc > top) top = sc; });
    return top;
  }

  /* ---------- finding the card ---------- */

  var BRIGHT = 236;        /* the card is white: nothing dimmer counts as card */
  var MAX_ANALYSIS = 420;  /* the copy that gets scanned pixel by pixel */

  function grayOf(canvas, maxSide) {
    var scale = Math.min(1, maxSide / Math.max(canvas.width, canvas.height));
    var w = Math.max(8, Math.round(canvas.width * scale));
    var h = Math.max(8, Math.round(canvas.height * scale));
    var c = document.createElement('canvas');
    c.width = w; c.height = h;
    var ctx = c.getContext('2d', { willReadFrequently: true });
    ctx.drawImage(canvas, 0, 0, w, h);
    var d = ctx.getImageData(0, 0, w, h).data;
    var g = new Float32Array(w * h);
    for (var i = 0, p = 0; i < d.length; i += 4, p++) g[p] = 0.299 * d[i] + 0.587 * d[i + 1] + 0.114 * d[i + 2];
    return { w: w, h: h, g: g, scale: canvas.width / w };
  }

  /* The colour around the card: the phone's page background, the header bar. */
  function ringMedian(a) {
    var w = a.w, h = a.h, band = Math.max(1, Math.round(Math.min(w, h) * 0.02));
    var vals = [];
    for (var y = 0; y < h; y++) {
      for (var x = 0; x < w; x++) {
        if (x >= band && x < w - band && y >= band && y < h - band) continue;
        vals.push(a.g[y * w + x]);
      }
    }
    vals.sort(function (p, q) { return p - q; });
    return vals[Math.floor(vals.length / 2)] || 0;
  }

  /* What counts as card-white depends on the page behind it: a grey app page
     needs a threshold above the page, a screenshot that is already only the
     card needs one under the card's own JPEG noise. */
  function brightThreshold(bg) {
    if (bg >= 250) return 246;
    if (bg >= 225) return Math.min(251, bg + 3);
    return BRIGHT;
  }

  /* Runs of true in a flag array, bridging holes no wider than maxGap. */
  function runs(flags, minLen, maxGap) {
    var out = [], start = -1, gap = 0, i;
    for (i = 0; i < flags.length; i++) {
      if (flags[i]) {
        if (start < 0) start = i;
        gap = 0;
      } else if (start >= 0) {
        gap++;
        if (gap > maxGap) {
          var end = i - gap;
          if (end - start + 1 >= minLen) out.push([start, end]);
          start = -1; gap = 0;
        }
      }
    }
    if (start >= 0) {
      var last = flags.length - 1 - gap;
      if (last - start + 1 >= minLen) out.push([start, last]);
    }
    return out;
  }

  /* The brightest large rectangle: rows that are mostly card-white, then the
     columns that are mostly card-white inside those rows. */
  function bandBox(a, t) {
    var w = a.w, h = a.h, x, y;
    var rowFlags = new Uint8Array(h);
    for (y = 0; y < h; y++) {
      var n = 0;
      for (x = 0; x < w; x++) if (a.g[y * w + x] >= t) n++;
      rowFlags[y] = n / w >= 0.45 ? 1 : 0;
    }
    var bands = runs(rowFlags, Math.max(6, Math.round(h * 0.08)), 2);
    var best = null;
    bands.forEach(function (b) {
      var y0 = b[0], y1 = b[1];
      var colFlags = new Uint8Array(w);
      for (x = 0; x < w; x++) {
        var n = 0;
        for (y = y0; y <= y1; y++) if (a.g[y * w + x] >= t) n++;
        colFlags[x] = n / (y1 - y0 + 1) >= 0.5 ? 1 : 0;
      }
      runs(colFlags, Math.max(6, Math.round(w * 0.3)), 2).forEach(function (c) {
        var box = { x0: c[0], x1: c[1], y0: y0, y1: y1 };
        var bw = box.x1 - box.x0 + 1, bh = box.y1 - box.y0 + 1;
        if (bw < w * 0.45 || bh < h * 0.18) return;
        if (!best || bw * bh > (best.x1 - best.x0 + 1) * (best.y1 - best.y0 + 1)) best = box;
      });
    });
    return best;
  }

  /* The QR as a dark blob, for when jsQR could not decode it but the code is
     still visibly there. */
  function qrBlob(a) {
    var w = a.w, h = a.h, i;
    var dark = new Uint8Array(w * h);
    for (i = 0; i < dark.length; i++) dark[i] = a.g[i] < 140 ? 1 : 0;
    var seen = new Uint8Array(w * h);
    var stack = new Int32Array(w * h);
    var best = null;
    for (var seed = 0; seed < dark.length; seed++) {
      if (!dark[seed] || seen[seed]) continue;
      var sp = 0;
      stack[sp++] = seed; seen[seed] = 1;
      var count = 0, x0 = w, x1 = -1, y0 = h, y1 = -1;
      while (sp) {
        var p = stack[--sp]; count++;
        var x = p % w, y = (p - x) / w;
        if (x < x0) x0 = x; if (x > x1) x1 = x;
        if (y < y0) y0 = y; if (y > y1) y1 = y;
        if (x > 0 && dark[p - 1] && !seen[p - 1]) { seen[p - 1] = 1; stack[sp++] = p - 1; }
        if (x < w - 1 && dark[p + 1] && !seen[p + 1]) { seen[p + 1] = 1; stack[sp++] = p + 1; }
        if (y > 0 && dark[p - w] && !seen[p - w]) { seen[p - w] = 1; stack[sp++] = p - w; }
        if (y < h - 1 && dark[p + w] && !seen[p + w]) { seen[p + w] = 1; stack[sp++] = p + w; }
      }
      var bw = x1 - x0 + 1, bh = y1 - y0 + 1;
      if (bw / bh < 0.75 || bw / bh > 1.33) continue;
      if (bw < w * 0.12 || bh < h * 0.05) continue;
      if (count / (bw * bh) < 0.25) continue;
      if (!best || count > best.count) best = { x0: x0, x1: x1, y0: y0, y1: y1, count: count };
    }
    return best;
  }

  /* Where the card sits relative to its QR, measured on real Nusuk permits: the
     card runs from about one and a half QR-heights above the code to one and
     three quarters below it, and about one QR-width on each side. */
  var PAD_X = 1.05, PAD_TOP = 1.5, PAD_BOTTOM = 1.75;

  function aroundQr(q) {
    var qw = q.x1 - q.x0 + 1, qh = q.y1 - q.y0 + 1;
    return {
      x0: q.x0 - PAD_X * qw, x1: q.x1 + PAD_X * qw,
      y0: q.y0 - PAD_TOP * qh, y1: q.y1 + PAD_BOTTOM * qh
    };
  }

  function cornersToBox(location) {
    if (!location) return null;
    var pts = [location.topLeftCorner, location.topRightCorner, location.bottomLeftCorner, location.bottomRightCorner]
      .filter(Boolean);
    if (pts.length < 4) return null;
    var xs = pts.map(function (p) { return p.x; }), ys = pts.map(function (p) { return p.y; });
    return { x0: Math.min.apply(null, xs), x1: Math.max.apply(null, xs), y0: Math.min.apply(null, ys), y1: Math.max.apply(null, ys) };
  }

  /* The card inside the screenshot, in the canvas's own pixels, or null when the
     screenshot is already just the card (or nothing card-shaped was found).
     qrBox is the QR's box in canvas pixels when it is already known. */
  function detectCardBox(canvas, qrBox) {
    if (!canvas || !canvas.width || !canvas.height) return null;
    var a = grayOf(canvas, MAX_ANALYSIS);
    var bg = ringMedian(a);
    var t = brightThreshold(bg);
    var band = bandBox(a, t);
    var s = a.scale;

    /* The QR is the one thing on the card that does not move between permits,
       so it is the anchor; the bright band only tightens the box to the card's
       own edges. */
    var anchor = qrBox || (function () {
      var b = qrBlob(a);
      return b ? { x0: b.x0 * s, x1: b.x1 * s, y0: b.y0 * s, y1: b.y1 * s } : null;
    })();

    var wholeBand = band && (band.x1 - band.x0 + 1) > a.w * 0.95 && (band.y1 - band.y0 + 1) > a.h * 0.95;
    var bandCanvas = band ? { x0: band.x0 * s, x1: (band.x1 + 1) * s, y0: band.y0 * s, y1: (band.y1 + 1) * s } : null;

    var box = null;
    if (anchor) {
      var base = aroundQr(anchor);
      /* Already the card: nothing outside it to cut. */
      var cw = Math.min(canvas.width, base.x1) - Math.max(0, base.x0);
      var ch = Math.min(canvas.height, base.y1) - Math.max(0, base.y0);
      if (cw > canvas.width * 0.92 && ch > canvas.height * 0.92) return null;
      if (bandCanvas && !wholeBand) {
        var cut = {
          x0: Math.max(bandCanvas.x0, base.x0), x1: Math.min(bandCanvas.x1, base.x1),
          y0: Math.max(bandCanvas.y0, base.y0), y1: Math.min(bandCanvas.y1, base.y1)
        };
        var qw = anchor.x1 - anchor.x0 + 1, qh = anchor.y1 - anchor.y0 + 1;
        if (cut.x1 - cut.x0 > qw * 1.6 && cut.y1 - cut.y0 > qh * 1.6) base = cut;
      }
      box = base;
    } else if (bandCanvas && !wholeBand) {
      box = bandCanvas;
    }
    if (!box) return null;

    var x = Math.max(0, Math.round(box.x0));
    var y = Math.max(0, Math.round(box.y0));
    var w = Math.min(canvas.width - x, Math.round(box.x1 - box.x0));
    var h = Math.min(canvas.height - y, Math.round(box.y1 - box.y0));

    /* Nothing card-shaped, or the whole screenshot is the card: leave it be. */
    if (w < canvas.width * 0.3 || h < canvas.height * 0.18) return null;
    if (w > canvas.width * 0.985 && h > canvas.height * 0.985) return null;

    /* A hair of padding, so the card's rounded edge is not clipped. */
    var padX = Math.round(canvas.width * 0.004), padY = Math.round(canvas.height * 0.004);
    x = Math.max(0, x - padX); y = Math.max(0, y - padY);
    w = Math.min(canvas.width - x, w + padX * 2);
    h = Math.min(canvas.height - y, h + padY * 2);
    return { x: x, y: y, w: w, h: h };
  }

  function crop(canvas, box) {
    var out = document.createElement('canvas');
    out.width = box.w; out.height = box.h;
    out.getContext('2d').drawImage(canvas, box.x, box.y, box.w, box.h, 0, 0, box.w, box.h);
    return out;
  }

  /* Small Arabic text needs room: OCR reads a card upscaled to about 1000px. */
  function upscale(canvas, targetW) {
    if (canvas.width >= targetW) return canvas;
    var scale = Math.min(3, targetW / canvas.width);
    var out = document.createElement('canvas');
    out.width = Math.round(canvas.width * scale);
    out.height = Math.round(canvas.height * scale);
    var ctx = out.getContext('2d');
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(canvas, 0, 0, out.width, out.height);
    return out;
  }

  /* The image the pilgrim's card carries. */
  function cardImage(canvas, max) {
    max = max || 900;
    var scale = Math.min(1, max / Math.max(canvas.width, canvas.height));
    var out = document.createElement('canvas');
    out.width = Math.round(canvas.width * scale);
    out.height = Math.round(canvas.height * scale);
    out.getContext('2d').drawImage(canvas, 0, 0, out.width, out.height);
    return out.toDataURL('image/jpeg', 0.75);
  }

  /* ---------- the QR ---------- */

  function readQr(canvas) {
    try {
      var ctx = canvas.getContext('2d', { willReadFrequently: true });
      var pixels = ctx.getImageData(0, 0, canvas.width, canvas.height);
      var code = root.jsQR ? root.jsQR(pixels.data, pixels.width, pixels.height) : null;
      if (!code) return null;
      return { data: code.data, parsed: parseQr(code.data), box: cornersToBox(code.location) };
    } catch (e) {
      return null;
    }
  }

  /* ---------- reading the name ---------- */

  /* The line of the OCR result that is most likely the name, with its box. */
  function bestLine(lines, names) {
    var best = null, bestScore = -1;
    (lines || []).forEach(function (ln) {
      var text = cleanName(ln.text);
      if (!text) return;
      var letters = (text.match(/[\u0621-\u064A]/g) || []).length;
      if (letters < 6) return;
      if (NOT_A_NAME.test(text)) return;
      var words = text.split(/\s+/).length;
      if (words < 2 || words > 6) return;
      var sc = scoreName(text, names) * 10 - (words > 5 ? 2 : 0);
      if (sc > bestScore) { bestScore = sc; best = { text: text, bbox: ln.bbox }; }
    });
    return best;
  }

  /* One OCR pass over the whole card, then a second pass on the name line alone:
     a single line with nothing around it reads better than the same line inside
     a page of text. The better of the two wins. */
  var workerPromise = null;
  function getWorker() {
    if (!root.Tesseract) return Promise.resolve(null);
    if (!workerPromise) {
      workerPromise = root.Tesseract.createWorker('ara').catch(function () { workerPromise = null; return null; });
    }
    return workerPromise;
  }

  async function readName(card, names, opts) {
    var tries = [];
    var worker = await getWorker();
    if (!worker) return { name: '', pass: 0, tries: tries };

    var big = upscale(card, 1000);
    await worker.setParameters({ tessedit_pageseg_mode: '6' });
    var first = await worker.recognize(big);
    var data = (first && first.data) || {};
    var name1 = nameFromOcr(data.text, names);
    tries.push({ pass: 'whole card', name: name1, score: +scoreName(name1, names).toFixed(3) });

    /* A clean match needs no second look, and a batch of screenshots is read
       with the one pass: the rows are reviewed anyway and the queue matters. */
    if (scoreName(name1, names) >= 0.95) return { name: name1, pass: 1, tries: tries };
    if (opts && opts.fast) return { name: name1, pass: 1, tries: tries };

    var pick = bestLine(data.lines, names);
    if (!pick || !pick.bbox) return { name: name1, pass: 1, tries: tries };

    var b = pick.bbox;
    var back = card.width / big.width;
    var padX = Math.round((b.x1 - b.x0) * 0.04) + 6;
    var padY = Math.round((b.y1 - b.y0) * 0.6) + 6;
    var sx = Math.max(0, Math.round((b.x0 - padX) * back));
    var sy = Math.max(0, Math.round((b.y0 - padY) * back));
    var sw = Math.min(card.width - sx, Math.round((b.x1 - b.x0 + padX * 2) * back));
    var sh = Math.min(card.height - sy, Math.round((b.y1 - b.y0 + padY * 2) * back));
    if (sw < 40 || sh < 10) return { name: name1, pass: 1, tries: tries };

    var lineCanvas = document.createElement('canvas');
    lineCanvas.width = sw; lineCanvas.height = sh;
    lineCanvas.getContext('2d').drawImage(card, sx, sy, sw, sh, 0, 0, sw, sh);
    await worker.setParameters({ tessedit_pageseg_mode: '7' });
    var second = await worker.recognize(upscale(lineCanvas, 1400));
    var name2 = cleanName(second && second.data && second.data.text);
    tries.push({ pass: 'name line', name: name2, score: +scoreName(name2, names).toFixed(3) });

    var better = scoreName(name2, names) > scoreName(name1, names) ? name2 : name1;
    return { name: better, pass: better === name2 ? 2 : 1, tries: tries };
  }

  /* ---------- the whole reading ---------- */

  function loadImage(url) {
    return new Promise(function (res, rej) {
      var i = new Image();
      i.onload = function () { res(i); };
      i.onerror = rej;
      i.src = url;
    });
  }

  /* From the file he drops to the row it fills. */
  async function readPermit(file, names, opts) {
    var url = URL.createObjectURL(file);
    var img = await loadImage(url);
    var full = document.createElement('canvas');
    var scale = Math.min(2, Math.max(1, 1400 / (img.width || 1)));
    full.width = Math.round(img.width * scale);
    full.height = Math.round(img.height * scale);
    full.getContext('2d').drawImage(img, 0, 0, full.width, full.height);

    /* The QR is read twice: on the whole screenshot, which is what locates the
       card, and then again on the crop, which is the reading that gets used. */
    var whole = readQr(full);
    var box = detectCardBox(full, whole && whole.box);
    var card = box ? crop(full, box) : full;
    var inside = readQr(card);
    var qr = (inside && inside.parsed) || (whole && whole.parsed) || null;

    var read = { name: '', pass: 0, tries: [] };
    try { read = await readName(card, names, opts); } catch (e) { read = { name: '', pass: 0, tries: [] }; }

    var image = cardImage(card);
    return {
      qr: qr,
      qrRaw: (inside && inside.data) || (whole && whole.data) || '',
      ocrName: read.name, ocrPass: read.pass, ocrTries: read.tries,
      img: image, thumb: image,
      cropped: !!box, box: box,
      size: { full: [full.width, full.height], card: [card.width, card.height] }
    };
  }

  root.PermitReader = {
    arNorm: arNorm, nk: nk, lev: lev, ratio: ratio,
    parseQr: parseQr, nameFromOcr: nameFromOcr, cleanName: cleanName, scoreName: scoreName,
    detectCardBox: detectCardBox, crop: crop, upscale: upscale, cardImage: cardImage,
    readQr: readQr, readName: readName, readPermit: readPermit
  };
})(typeof window !== 'undefined' ? window : globalThis);
