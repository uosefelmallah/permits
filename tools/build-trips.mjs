/* Encrypt trip files into the site's data/trips.json.
 *
 * Usage:  node tools/build-trips.mjs <plaintext-dir> <out-file>
 *
 * Each <plaintext-dir>/*.json holds: { "password": "...", "trip": { ... } }
 * Only ciphertext is written to the site. Plaintext stays out of the repo.
 */
import { webcrypto as crypto } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const ITERATIONS = 310000;
const enc = new TextEncoder();

const srcDir = process.argv[2];
const outFile = process.argv[3];
if (!srcDir || !outFile) {
  console.error('usage: node tools/build-trips.mjs <plaintext-dir> <out-file>');
  process.exit(2);
}

function b64(buf) {
  return Buffer.from(buf).toString('base64');
}

async function encryptTrip(password, trip) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const base = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']
  );
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, tagLength: 128 }, key, enc.encode(JSON.stringify(trip))
  );
  return { salt: b64(salt), iv: b64(iv), ct: b64(ct) };
}

const files = (await fs.readdir(srcDir)).filter((f) => f.endsWith('.json')).sort();
if (!files.length) {
  console.error('no trip files in ' + srcDir);
  process.exit(1);
}

const trips = [];
for (const file of files) {
  const raw = JSON.parse(await fs.readFile(path.join(srcDir, file), 'utf8'));
  if (!raw.password || !raw.trip) {
    console.error(file + ': needs "password" and "trip"');
    process.exit(1);
  }
  trips.push(await encryptTrip(raw.password, raw.trip));
  console.log('encrypted ' + file + ' (' + raw.trip.permits?.length + ' permits)');
}

const out = { version: 1, kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations: ITERATIONS }, trips };
await fs.mkdir(path.dirname(outFile), { recursive: true });
await fs.writeFile(outFile, JSON.stringify(out));
console.log('wrote ' + outFile + ' (' + Buffer.byteLength(JSON.stringify(out)) + ' bytes, ' + trips.length + ' trips)');
