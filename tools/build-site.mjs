/* Build the site's data files from plaintext trip sources.
 *
 * Usage:  node tools/build-site.mjs <src-dir> <site-dir>
 *
 * <src-dir>/supervisor.json : { "password": "..." }
 * <src-dir>/trips.json      : { "trips": [ {
 *      id, password, title, date, demo,
 *      underYear: [ { n, name } ],                       // legacy page only
 *      people: [ { section: "women"|"men", n, name,
 *                  dob: "YYYY-MM-DD" | null,      // birth date: the pilgrim gate
 *                  visa: "..." | null,            // optional alternative secret
 *                  passport: "..." | null,        // optional alternative secret
 *                  noBooking: "child" | null,     // no booking at all: nothing to wait for
 *                  noBookingReason: "..." | null, // the words shown as السبب on that card
 *                  permit: null | { n, slot, permit_no, note, card } } ]
 *   } ] }
 *
 * Writes, everything sealed:
 *   data/index.json           the names index, sealed with the supervisor password
 *   data/cards/<id>.json      one person's card, keyed from name + birth date
 *   data/admin.json           trip table for the supervisor, with each trip's
 *                             own random key inside, so the supervisor password
 *                             alone opens every trip
 *   data/trips/<opaque>.json  one trip's permits, keyed from that random key
 *   data/trips.json           legacy single-password payload for permits.html / under-1.html
 *
 * No passport number, phone number or birth date is ever written outside a
 * ciphertext, except the birth date inside data/trips/<id>.json (supervisor only).
 */
import { webcrypto as crypto } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const ITERATIONS = 310000;
const enc = new TextEncoder();

const srcDir = process.argv[2];
const siteDir = process.argv[3];
if (!srcDir || !siteDir) {
  console.error('usage: node tools/build-site.mjs <src-dir> <site-dir>');
  process.exit(2);
}

function b64(buf) { return Buffer.from(buf).toString('base64'); }

/* Must match arNorm() in app2.js exactly: the pilgrim's card key depends on it. */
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
const nk = (s) => arNorm(s).replace(/\s+/g, '');

async function sha256hex(s) {
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(s));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/* A trip payload is sealed with its own random key; the key travels inside
   admin.json, which is the only thing the supervisor password opens. */
async function encryptRaw(keyB64, payload) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await crypto.subtle.importKey('raw', Buffer.from(keyB64, 'base64'), { name: 'AES-GCM' }, false, ['encrypt']);
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 }, key, enc.encode(JSON.stringify(payload))
  );
  return { iv: b64(iv), ct: b64(ct) };
}

function opaqueId() {
  const bytes = crypto.getRandomValues(new Uint8Array(9));
  return Buffer.from(bytes).toString('hex');
}

async function encrypt(password, payload) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
  );
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 }, key, enc.encode(JSON.stringify(payload))
  );
  return { iterations: ITERATIONS, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

const SECTION_TITLES = { women: 'نساء', men: 'رجال' };
/* A permit's barcode opens ninety minutes before its visit. */
const BARCODE_LEAD_MS = 90 * 60 * 1000;

function barcodeAt(visitAt) {
  if (!visitAt) return null;
  const t = Date.parse(visitAt);
  return Number.isFinite(t) ? new Date(t - BARCODE_LEAD_MS).toISOString() : null;
}
const SECTION_ORDER = ['women', 'men'];

const supervisor = JSON.parse(await fs.readFile(path.join(srcDir, 'supervisor.json'), 'utf8'));
/* One supervisor level, several passwords: each seals the same trip table, so
   either password opens it and neither is a lesser tier. */
const supervisorPasswords = (Array.isArray(supervisor.passwords)
  ? supervisor.passwords
  : (supervisor.password ? [supervisor.password] : [])).filter(Boolean);
if (!supervisorPasswords.length) {
  console.error('supervisor.json needs "passwords": [ ... ]');
  process.exit(2);
}
const tripsFile = JSON.parse(await fs.readFile(path.join(srcDir, 'trips.json'), 'utf8'));

const dataDir = path.join(siteDir, 'data');
await fs.mkdir(path.join(dataDir, 'cards'), { recursive: true });
await fs.mkdir(path.join(dataDir, 'trips'), { recursive: true });
for (const f of await fs.readdir(path.join(dataDir, 'cards'))) {
  if (f.endsWith('.json')) await fs.rm(path.join(dataDir, 'cards', f));
}
for (const f of await fs.readdir(path.join(dataDir, 'trips'))) {
  if (f.endsWith('.json')) await fs.rm(path.join(dataDir, 'trips', f));
}

const index = { version: 2, meta: null, people: [] };
const adminTrips = [];
const legacy = { version: 1, kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS }, trips: [] };

for (const trip of tripsFile.trips) {
  const sections = SECTION_ORDER.map((key) => ({ key, title: SECTION_TITLES[key], permits: [] }));
  /* A section can be closed once its visit is over: the flag travels in the
     data, so closing or reopening is this one list in the trip source. */
  const closedSections = new Set(Array.isArray(trip.closedSections) ? trip.closedSections : []);
  const visitTimes = (trip.visitTimes && typeof trip.visitTimes === 'object') ? trip.visitTimes : {};
  const legacyPermits = [];

  for (const person of trip.people) {
    const id = 'p-' + (await sha256hex(trip.id + '|' + person.section + '|' + person.n + '|' + nk(person.name))).slice(0, 12);
    const permit = person.permit || null;
    /* A permit whose name does not exactly match the roster line stays with the
       supervisor but is not attached to the pilgrim until someone confirms it. */
    const pending = !!(permit && permit.pending);
    const payload = {
      name: person.name,
      section: person.section,
      sectionTitle: SECTION_TITLES[person.section],
      closed: closedSections.has(person.section),
      /* A person who carries no booking at all (a child): the card says there
         is nothing to wait for, so no countdown and no barcode. */
      noBooking: person.noBooking || null,
      noBookingReason: person.noBookingReason || null,
      visitAt: visitTimes[person.section] || null,
      barcodeAt: barcodeAt(visitTimes[person.section]),
      tripTitle: trip.title,
      tripDate: trip.date || '',
      visitDate: trip.visitDate || '',
      demo: !!trip.demo,
      hasPermit: !!permit && !pending,
      pendingPermit: pending,
      pendingName: pending ? (permit.permitName || null) : null,
      n: permit ? permit.n : null,
      slot: permit && permit.slot ? permit.slot : null,
      permit_no: permit && permit.permit_no ? permit.permit_no : null,
      note: permit && permit.note ? permit.note : null,
      barcode: permit && permit.card ? { img: permit.card } : null
    };
    /* One variant per secret the person can prove: their birth date today, a
       visa or passport number if a trip ever uses that instead. A person with
       no secret gets no card file at all, so nothing can be opened by name. */
    const secrets = [];
    if (person.dob) secrets.push(person.dob);
    if (person.visa) secrets.push(person.visa);
    if (person.passport) secrets.push(person.passport);
    if (secrets.length) {
      const variants = [];
      for (const secret of secrets) {
        variants.push(await encrypt(arNorm(person.name) + '|' + secret, payload));
      }
      await fs.writeFile(path.join(dataDir, 'cards', id + '.json'), JSON.stringify({ variants }));
    }

    index.people.push({
      id, trip: trip.id, section: person.section, name: person.name,
      factor: person.dob ? 'dob' : (person.visa || person.passport ? 'number' : null)
    });

    const sec = sections.find((s) => s.key === person.section);
    if (sec) {
      sec.permits.push({
        n: person.n,
        name: person.name,
        dob: person.dob,
        visitDate: trip.visitDate || '',
        hasPermit: !!permit,
        noBooking: person.noBooking || null,
        noBookingReason: person.noBookingReason || null,
        pending: pending,
        permitName: permit ? (permit.permitName || null) : null,
        slot: payload.slot,
        permit_no: payload.permit_no,
        note: payload.note,
        barcode: payload.barcode
      });
    }
    if (permit && person.section === 'women' && !trip.demo) {
      legacyPermits.push({ n: permit.n, name: person.name, barcode: permit.card ? { img: permit.card } : null });
    }
  }

  const tripPayload = {
    id: trip.id,
    title: trip.title,
    date: trip.date || '',
    visitDate: trip.visitDate || '',
    demo: !!trip.demo,
    sections: sections.map((s) => ({
      key: s.key, title: s.title, closed: closedSections.has(s.key),
      visitAt: visitTimes[s.key] || null, barcodeAt: barcodeAt(visitTimes[s.key]),
      count: s.permits.length, permits: s.permits
    }))
  };
  const tripKey = b64(crypto.getRandomValues(new Uint8Array(32)));
  const tripFile = opaqueId();
  await fs.writeFile(path.join(dataDir, 'trips', tripFile + '.json'), JSON.stringify(await encryptRaw(tripKey, tripPayload)));

  adminTrips.push({
    id: trip.id,
    file: tripFile,
    key: tripKey,
    title: trip.title,
    date: trip.date || '',
    demo: !!trip.demo,
    count: trip.people.length,
    permits: sections.reduce((a, s) => a + s.permits.filter((p) => p.permit_no || p.barcode).length, 0),
    gate: trip.people.some((p) => p.dob) ? 'dob' : (trip.people.some((p) => p.visa || p.passport) ? 'number' : null),
    sections: sections.map((s) => ({
      key: s.key, title: s.title, closed: closedSections.has(s.key),
      visitAt: visitTimes[s.key] || null, barcodeAt: barcodeAt(visitTimes[s.key]),
      count: s.permits.length, permits: s.permits.filter((p) => p.permit_no || p.barcode).length
    }))
  });

  if (!trip.demo) {
    legacy.trips.push(await encrypt(trip.password, {
      title: trip.title,
      date: trip.date || '',
      demo: false,
      permits: legacyPermits,
      underYear: trip.underYear || []
    }));
  }
}

/* Year range for the birth-date picker: this year down past the oldest person. */
const dobYears = tripsFile.trips.flatMap((t) => t.people.map((p) => p.dob)).filter(Boolean).map((d) => parseInt(d.slice(0, 4), 10));
index.meta = {
  maxYear: new Date().getFullYear(),
  minYear: dobYears.length ? Math.min.apply(null, dobYears) - 2 : 1940
};

/* The names index is sealed with the supervisor password, one copy per
   password, so the published file lists nobody. admin.html opens it after
   sign-in. */
const indexVariants = [];
for (const pw of supervisorPasswords) indexVariants.push(await encrypt(pw, index));
await fs.writeFile(path.join(dataDir, 'index.json'), JSON.stringify({ v: 1, variants: indexVariants }));
const adminVariants = [];
for (const pw of supervisorPasswords) adminVariants.push(await encrypt(pw, { trips: adminTrips }));
await fs.writeFile(path.join(dataDir, 'admin.json'), JSON.stringify({ variants: adminVariants }));
await fs.writeFile(path.join(dataDir, 'trips.json'), JSON.stringify(legacy));

console.log('index: ' + index.people.length + ' people');
console.log('cards: ' + index.people.length + ' files');
console.log('admin: ' + adminTrips.length + ' trips -> ' + adminTrips.map((t) => t.title + ' (' + t.permits + '/' + t.count + ')').join(', '));
console.log('legacy trips.json: ' + legacy.trips.length + ' trip(s)');
