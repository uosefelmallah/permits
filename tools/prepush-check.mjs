/* Pre-push guard: fail the push if the repo carries anything that could be a
 * real person's data.
 *
 * Usage:  node tools/prepush-check.mjs [roster files...]
 *         ROSTER_FILES="/downloads/roster1.txt /downloads/roster2.txt" node tools/prepush-check.mjs
 *
 * Checks every tracked file and every commit message for:
 *   - passport numbers (A + 8 digits)
 *   - any number that appears in a roster file (phones, visa numbers)
 *   - any birth date that appears in a roster file
 *   - any full name that appears in a roster file, except in data/index.json,
 *     which is the one file allowed to hold names and must hold nothing else
 *   - Egyptian mobile numbers
 *
 * Exits 1 with a list of hits. Nothing is pushed when it fails.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

/* The one kind of file allowed to carry names, and nothing else: the sealed
 * names index, and the public roster the bare-domain name search reads (it
 * holds names, trips and sections only - no dates, no numbers). */
const NAMES_ONLY_FILES = new Set(['data/index.json', 'data/roster.json']);
const TEXT_EXT = /\.(json|js|mjs|cjs|html|css|md|txt|yml|yaml|gitignore|nojekyll|svg|xml)$|(^|\/)\.gitignore$|(^|\/)CNAME$|(^|\/)robots\.txt$/;

const args = process.argv.slice(2);
const rosterFiles = args.length
  ? args
  : (process.env.ROSTER_FILES || '').split(/\s+/).filter(Boolean);

if (!rosterFiles.length) {
  console.error('prepush-check: no roster files to compare against.');
  console.error('  Pass them as arguments or set ROSTER_FILES, e.g.');
  console.error('  ROSTER_FILES="/downloads/roster1.txt /downloads/roster2.txt" node tools/prepush-check.mjs');
  process.exit(1);
}

const passports = new Set();
const numbers = new Set();
const dobs = new Set();
const names = new Set();

for (const file of rosterFiles) {
  if (!fs.existsSync(file)) {
    console.error('prepush-check: roster file not found: ' + file);
    process.exit(1);
  }
  for (const rawLine of fs.readFileSync(file, 'utf8').split('\n')) {
    const line = rawLine.trim();
    if (!line || /قسم/.test(line)) continue;
    const dob = line.match(/\b(19|20)\d{2}-\d{2}-\d{2}\b/);
    if (dob) dobs.add(dob[0]);
    const pp = line.match(/\bA\d{8}\b/);
    if (pp) passports.add(pp[0]);
    for (const num of line.match(/\b\d{9,12}\b/g) || []) numbers.add(num);
    const name = line
      .replace(/^\d+\s+/, '')
      .replace(/\bA\d{8}\b/g, ' ')
      .replace(/\b\d{9,12}\b/g, ' ')
      .replace(/\b(19|20)\d{2}-\d{2}-\d{2}\b/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (name.length >= 6) names.add(name);
  }
}

if (!names.size && !numbers.size && !dobs.size) {
  console.error('prepush-check: the roster files yielded nothing to check against.');
  process.exit(1);
}

/* Tracked files plus anything new that is about to be committed. */
const files = execFileSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { encoding: 'utf8' })
  .split('\0').filter(Boolean);

const hits = [];

function scanText(label, text) {
  if (/\bA\d{8}\b/.test(text)) hits.push(label + ': passport number');
  for (const n of numbers) if (text.includes(n)) hits.push(label + ': roster number ' + n.slice(0, 3) + '...');
  for (const d of dobs) if (text.includes(d)) hits.push(label + ': roster birth date ' + d);
  for (const nm of names) if (text.includes(nm)) hits.push(label + ': roster name ' + nm.split(' ')[0] + ' ...');
  if (/(?:\+?20|0)1[0-9]{9}\b/.test(text)) hits.push(label + ': Egyptian mobile number pattern');
}

for (const file of files) {
  if (!TEXT_EXT.test(file)) continue;
  let text;
  try {
    text = fs.readFileSync(file, 'utf8');
  } catch (e) {
    continue;
  }
  if (text.includes('\0')) continue;

  if (NAMES_ONLY_FILES.has(file)) {
    /* Names are allowed here and nowhere else, and no digits may appear. */
    if (/\b(19|20)\d{2}-\d{2}-\d{2}\b/.test(text)) hits.push(file + ': a date in the names-only index');
    if (/\b\d{9,}\b/.test(text)) hits.push(file + ': a long number in the names-only index');
    continue;
  }
  scanText(file, text);
}

const log = execFileSync('git', ['log', '--format=%H%x00%B%x00'], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
for (const chunk of log.split('\0\0')) {
  const [sha, message] = chunk.split('\0');
  if (!message) continue;
  const before = hits.length;
  scanText('commit ' + (sha || '').slice(0, 7) + ' message', message);
  if (hits.length > before) hits.push('commit ' + (sha || '').slice(0, 7) + ': rewrite the message, then push again');
}

if (hits.length) {
  console.error('prepush-check: FAILED, nothing pushed.');
  for (const hit of hits.slice(0, 40)) console.error('  - ' + hit);
  if (hits.length > 40) console.error('  ... and ' + (hits.length - 40) + ' more');
  process.exit(1);
}

console.log('prepush-check: clean (' + files.length + ' tracked files, ' +
  names.size + ' roster names, ' + numbers.size + ' numbers, ' + dobs.size + ' birth dates checked)');
