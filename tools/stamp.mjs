/* Add a content-hash query to the css/js references in every page so phones
   never serve a stale stylesheet after a deploy.
   Usage: node tools/stamp.mjs [site-dir]   (run before uploading) */
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';

const dir = process.argv[2] || '.';
const pages = (await fs.readdir(dir)).filter((f) => f.endsWith('.html'));

const hashes = {};
for (const target of ['style.css', 'app.js', 'app2.js', 'theme.css', 'permit-reader.js', 'trip.js']) {
  const buf = await fs.readFile(path.join(dir, target));
  hashes[target] = createHash('sha256').update(buf).digest('hex').slice(0, 8);
}

for (const page of pages) {
  const file = path.join(dir, page);
  let html = await fs.readFile(file, 'utf8');
  for (const target of Object.keys(hashes)) {
    const re = new RegExp('(["\'])' + target.replace('.', '\\.') + '(\\?v=[a-f0-9]+)?\\1', 'g');
    html = html.replace(re, '$1' + target + '?v=' + hashes[target] + '$1');
  }
  await fs.writeFile(file, html);
  console.log(page + ' stamped');
}
console.log(Object.entries(hashes).map(([k, v]) => k + ' -> ' + v).join('\n'));
