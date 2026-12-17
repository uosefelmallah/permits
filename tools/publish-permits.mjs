/* The permit pipeline, driven headlessly through the deployed dashboard's own
 * code (meeza.online/admin.html): its sign-in, its decrypt, its seal, its
 * writes. Nothing about the crypto is reimplemented here.
 *
 *   node pipeline.mjs read   <dir>              -> parsed table, no writes
 *   node pipeline.mjs write  <confirmed.json>   -> seal and publish
 *
 * confirmed.json: [{ file, personIndex }] — the mapping the parent approved.
 */
import puppeteer from 'puppeteer-core';
import fs from 'node:fs';
import path from 'node:path';

const PASSWORD_FILE = '/home/sandbox/.vault/meeza-dashboard-password-meeza-online-a6b5c7/password';
const EMAIL = 'youssefabozaid023@gmail.com';
const TRIP_ID = 't-14-12-batoul';
const SECTION = 'women';

const mode = process.argv[2];
const arg = process.argv[3];
if (!mode || !arg) { console.error('usage: node pipeline.mjs read <dir> | write <confirmed.json>'); process.exit(1); }

const password = fs.readFileSync(PASSWORD_FILE, 'utf8').trim();

const browser = await puppeteer.launch({
  executablePath: '/usr/bin/google-chrome', headless: 'new',
  args: ['--no-sandbox', '--disable-dev-shm-usage'], protocolTimeout: 300000
});
const page = await browser.newPage();
const errs = [];
page.on('pageerror', e => errs.push('pageerror: ' + e.message));
await page.goto('https://meeza.online/admin.html?x=pipe', { waitUntil: 'networkidle2', timeout: 60000 });
await page.waitForFunction('window.__admin && window.__admin.publish', { timeout: 30000 });

/* Sign in as him and open the trip: this is the dashboard's own path. */
const opened = await page.evaluate(async (email, pw, tripId) => {
  try {
    await window.__admin.signIn(email, pw);
    await window.__admin.openTrips();
    const trip = window.__admin.state.trips.filter(t => t.id === tripId)[0];
    if (!trip) return { error: 'trip not found', trips: window.__admin.state.trips.map(t => t.id) };
    await window.__admin.chooseTrip(trip);
    const S = window.__admin.state;
    return {
      ok: true,
      trip: { id: S.trip.id, title: S.trip.title, sections: (S.trip.sections || []).map(s => ({ key: s.key, title: s.title, visitAt: s.visitAt, barcodeAt: s.barcodeAt, closed: !!s.closed, permits: (s.permits || []).length, withPermit: (s.permits || []).filter(p => p.hasPermit).length })) },
      people: S.people.length,
      women: S.people.filter(p => p.section === 'women').length,
      withDob: S.people.filter(p => p.section === 'women' && p.dob).length
    };
  } catch (e) { return { error: String(e && e.message || e) }; }
}, EMAIL, password, TRIP_ID);
console.error('OPEN ' + JSON.stringify(opened));
if (!opened.ok) { console.error('could not open the trip'); await browser.close(); process.exit(2); }

async function readOne(file) {
  const b64 = fs.readFileSync(file).toString('base64');
  return page.evaluate(async (b64) => {
    const bin = atob(b64);
    const u8 = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) u8[i] = bin.charCodeAt(i);
    let r = null;
    try { r = await window.__admin.readImage(new File([u8], 'p.jpg', { type: 'image/jpeg' }), true); }
    catch (e) { return { failed: String(e && e.message || e) }; }
    const hit = r.ocrName ? window.__admin.bestPerson(r.ocrName) : null;
    return {
      cropped: r.cropped,
      permit_no: r.qr ? r.qr.permit_no : null,
      visitStart: r.qr ? r.qr.visitStart : null,
      visitEnd: r.qr ? r.qr.visitEnd : null,
      ocrName: r.ocrName || '',
      matched: hit ? hit.person.name : null,
      personIndex: hit ? window.__admin.state.people.indexOf(hit.person) : null,
      section: hit ? hit.person.section : null,
      dob: hit ? hit.person.dob || '' : '',
      score: hit ? +hit.score.toFixed(3) : null,
      imgLen: (r.img || '').length
    };
  }, b64);
}

if (mode === 'read') {
  const files = fs.readdirSync(arg).filter(f => /\.(jpe?g|png|webp|heic)$/i.test(f)).sort();
  const out = [];
  for (const f of files) {
    const got = await readOne(path.join(arg, f));
    out.push({ file: f, ...got });
    console.error(f + '  ' + (got.failed ? 'FAILED ' + got.failed
      : (got.permit_no || 'no-qr') + ' | ' + (got.visitStart || '') + ' | ' + got.ocrName +
        ' -> ' + (got.matched || 'NO MATCH') + (got.score ? ' ' + got.score : '') + (got.cropped ? '' : ' [not cropped]')));
  }
  fs.writeFileSync('/tmp/t/read-table.json', JSON.stringify({ opened, rows: out, errors: errs.slice(0, 5) }, null, 1));
  console.error('wrote /tmp/t/read-table.json');
} else {
  const confirmed = JSON.parse(fs.readFileSync(arg, 'utf8'));
  const dir = path.dirname(path.resolve(arg));
  const built = [];
  for (const item of confirmed) {
    const file = path.isAbsolute(item.file) ? item.file : path.join(dir, item.file);
    const got = await readOne(file);
    if (got.failed || !got.permit_no || !got.imgLen) { built.push({ file: item.file, skipped: got.failed || 'no qr' }); continue; }
    built.push({ file: item.file, personIndex: item.personIndex, permit_no: got.permit_no, visitStart: got.visitStart });
  }
  const missing = built.filter(b => b.skipped);
  if (missing.length) { console.error('STOP, these did not read: ' + JSON.stringify(missing)); await browser.close(); process.exit(3); }

  /* Push the rows the supervisor would have in front of him, then publish. */
  const result = await page.evaluate(async (built, files) => {
    const S = window.__admin.state, rows = window.__admin.rows();
    rows.length = 0;
    for (let i = 0; i < built.length; i++) {
      const b64 = files[i];
      const bin = atob(b64);
      const u8 = new Uint8Array(bin.length);
      for (let k = 0; k < bin.length; k++) u8[k] = bin.charCodeAt(k);
      const r = await window.__admin.readImage(new File([u8], 'p.jpg', { type: 'image/jpeg' }), true);
      rows.push({
        personIndex: built[i].personIndex, permit_no: r.qr.permit_no, slot: r.qr.visitStart.slice(11, 16),
        qrOk: true, ocrName: r.ocrName || '', img: r.img, thumb: r.thumb, cropped: !!r.cropped
      });
    }
    window.__admin.paintRows();
    await window.__admin.publish();
    const msg = document.getElementById('publish-msg').innerText;
    const sec = (S.trip.sections || []).filter(s => s.key === 'women')[0] || {};
    return { msg, permits: (sec.permits || []).filter(p => p.hasPermit).length, total: (sec.permits || []).length };
  }, built.map(b => ({ personIndex: b.personIndex })), confirmed.map(c => fs.readFileSync(path.isAbsolute(c.file) ? c.file : path.join(dir, c.file)).toString('base64')));
  console.error('PUBLISH ' + JSON.stringify(result));
}
console.error('page errors: ' + JSON.stringify(errs.slice(0, 3)));
await browser.close();
