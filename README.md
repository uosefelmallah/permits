# meeza.online — تصاريح المعتمرين

A small static site with two doors:

- **معتمر** types their name, picks it from the matches, then proves a second factor (birth date,
  or a visa/passport number if a trip is set up that way). Their permit card opens only on a match.
- **مشرف** enters the supervisor password, picks the trip, picks the section (نساء / رجال), enters
  that trip's password, and sees that section's permits.

Everything runs in the browser. There is no server and no database.

## Why the repo is safe to be public

All personal data is ciphertext, and the keys never leave the visitor's browser.

- `data/cards/<id>.json` — one person's card, encrypted with AES-GCM under a key derived with
  PBKDF2-SHA256 (310,000 iterations) from `normalized name + "|" + birth date`. Wrong date means the
  blob fails its authentication tag, so nothing opens. A person with no birth date on file has **no
  card file at all**, so their name alone cannot open anything.
- `data/trips/<id>.json` — one trip's permits, under that trip's password.
- `data/admin.json` — the trip table, under the supervisor password.
- `data/index.json` — names only, in the clear. This is what the pilgrim search reads, so anyone with
  the link can see the roster of names. It carries no birth date, passport, visa or phone number.

Never published anywhere: passport numbers, visa numbers, phone numbers. Birth dates appear only
inside `data/trips/<id>.json`, which needs the trip password.

`data/trips.json` is the old single-password payload, kept so `permits.html` and `under-1.html`
(previous trips) keep working. New trips do not need it.

## Files

- `index.html`, `app2.js`, `style.css` — the two-role page.
- `permits.html`, `under-1.html`, `app.js` — the older single-password pages, left in place.
- `data/*` — generated. Never edit by hand.
- `tools/build-site.mjs` — builds every data file from plaintext sources kept outside this repo.
- `tools/stamp.mjs` — adds a content hash `?v=` to the css/js links so phones pick up a new file.
  Run it before every upload.
- `CNAME` — the custom domain.

## Adding or updating a trip

Plaintext sources live outside this repo:

```json
// supervisor.json
{ "password": "..." }

// trips.json
{ "trips": [ {
  "id": "t-13-12",
  "password": "the-trip-password",
  "title": "رحلة تجريبية (بيانات وهمية)",
  "date": "14 ديسمبر 2026",
  "demo": false,
  "underYear": [ { "n": 1, "name": "..." } ],
  "people": [ {
    "section": "women",            // women | men
    "n": 1,
    "name": "فاطمه محمد احمد التجريبيه",
    "dob": "1979-04-12",           // null = no pilgrim gate for this person yet
    "visa": null,                  // optional alternative secret
    "passport": null,              // optional alternative secret
    "permit": { "n": 1, "slot": "08:00", "permit_no": "1000000001", "note": null, "card": "data:image/jpeg;base64,..." }
  } ]
} ] }
```

Then:

```bash
node tools/build-site.mjs <src-dir> .
node tools/stamp.mjs .
```

Commit and push `data/`. `"demo": true` shows a banner saying the data is fake; demo trips are left
out of the legacy payload.

## Before every push

Never push by hand. `tools/safe-push.sh` runs `tools/prepush-check.mjs` first and refuses to
push when it finds anything that could be a real person's data: a passport number, a number or
birth date that appears in a roster file, a roster name outside `data/index.json`, an Egyptian
mobile number, or any of those in a commit message. It scans every tracked file, every new file
about to be committed, and the whole commit log.

```bash
GITHUB_TOKEN_FILE=/path/to/token \
ROSTER_FILES="/path/roster1.txt /path/roster2.txt" \
tools/safe-push.sh origin main
```

Keep the roster files outside this repo. The check fails closed: no roster files, no push.
