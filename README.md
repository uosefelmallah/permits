# meeza.online — permit page

A small static page for pilgrims: open the link, type the trip password, find your name, see your permit.

## Why the repo is safe to be public

The page is public, the data is not. `data/trips.json` holds one AES-GCM encrypted blob per trip,
keyed from that trip's password with PBKDF2-SHA256 (310,000 iterations, random 16-byte salt, random
12-byte IV). Decryption happens in the visitor's browser with the Web Crypto API. There is no password
in the source, no server, and no plaintext passport, visa or permit data anywhere in this repository.

Wrong password = the blob fails its authentication tag and nothing is shown.

## Files

- `index.html`, `style.css`, `app.js` — the page.
- `data/trips.json` — encrypted trips only. Generated, never edited by hand.
- `tools/build-trips.mjs` — encrypts plaintext trip files into `data/trips.json`.
- `tools/stamp.mjs` — adds a content-hash `?v=` to the css/js links in `index.html` so phones pick up a new stylesheet after a deploy. Run it before every upload.
- `CNAME` — the custom domain.

## Adding or updating a trip

Plaintext trip files live outside this repo. Each one looks like:

```json
{ "password": "the-trip-password", "trip": { "title": "...", "date": "...", "bus": "3",
  "permits": [ { "name": "...", "slot": "...", "permit_no": "...", "group": "...", "note": "..." } ] } }
```

Then:

```bash
node tools/build-trips.mjs <plaintext-dir> data/trips.json
```

Commit and push `data/trips.json`. Keep the plaintext directory out of the repo (see `.gitignore`).
Changing a trip password means re-running the build with the new password in that trip's file.

`"demo": true` on a trip shows a banner saying the data is fake. Remove it for real trips.
