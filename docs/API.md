# MedSeal — API (FastAPI, prefix `/api`)

Interactive image uploads: `multipart/form-data`, field `file` (DICOM `.dcm` or `.png`). Images returned as base64 PNG previews (no `data:` prefix — use `data:image/png;base64,${preview_png}`).
Interactive docs while the backend runs: http://localhost:8000/docs. CORS allows `http://localhost:3000`.

Errors: `{"detail": "message"}` with status `404` (not found), `409` (conflict), `413` (file too large, > 50 MB, or decodes to > 64 Mpx), `429` (more than 120 POSTs — or expensive public GETs: `/ledger/check`, `*/pdf`, `*/qr.png` — per minute from one IP; `Retry-After` header), `415` (not a DICOM/PNG), `422` (missing/invalid field).
All times are UTC ISO strings: `"2026-09-26T10:00:00Z"`.

## Devices
| Method | Path | Auth | Body | Returns |
|---|---|---|---|---|
| GET | `/devices` | admin | — | list of devices |
| POST | `/devices` | admin session | `{name, hospital}` | `201` device + a **one-time** bearer token; key pair is generated, private key stays server-side only |
| POST | `/devices/{id}/revoke` | admin session | — | device with `revoked: true` |

Device: `{id, name, hospital, public_key_hex, revoked, created_at}` (create also returns `token`, once — see below).
Production uses personal sessions. A static `MEDSEAL_ADMIN_TOKEN` is a development-only substitute. Missing credentials give 401 and insufficient roles give 403.

**Device tokens.** `POST /devices` mints a random bearer token and returns it **only in that response**; only its
sha256 (`token_hash`) is stored. That token — not `device_id` — is what proves a request comes from a given
scanner gateway, so keep it as secret as the private key: never in a browser-exposed `NEXT_PUBLIC_*` var. The demo
gateway's device is created with `backend/scripts/create_demo_device.py` (bypasses HTTP, no admin session needed for
that one bootstrap step), and its token stays with the gateway.

## Seal
`POST /seal` — form: `file`; **`Authorization: Bearer <device token>`** — the device is resolved from the token,
there is no `device_id` field anymore (a client can no longer seal as an arbitrary device).
```json
{ "seal_id": 12, "uid": "1.3.6.1...", "device_id": 1, "tiles": 256, "tile": 32,
  "shape": [512, 512], "root": "9f2c…", "created_at": "2026-09-26T10:00:00Z",
  "download_url": "/api/seal/12/file", "seal_ms": 0.7 }
```
- `401` missing/invalid device token, `403` the device is revoked.
- Sealing the same image again on the same device returns the existing seal (same `seal_id`).
- `409` if the image ID is already sealed with different pixels, or (P1-03) if an image with no ID is a partial content match of an already-sealed image ("Image is derived from sealed image #N").
- `root` is 64 hex chars; show a short form in the UI (e.g. first 8 + "…").
- For the website the server forwards a personal operator or administrator session. The backend chooses
  the lowest-ID active certified device at that account's hospital. Missing hospital gives 403, no matching
  device gives 409. A matching seal from any other device gives a generic 409 and no QR token.

### Website sign-in (production; replaced the P1-01 Basic Auth)
People sign in at `/login`. `POST /api/session/login` (Next.js) calls the backend `POST /auth/login` and stores
the session token in an httpOnly, Secure, SameSite=Strict cookie — the page's JavaScript never sees it. Route
handlers (`by_billy/frontend/src/lib/session.ts`) forward it as `Authorization: Bearer …`; the backend decides
every role. `src/proxy.ts` sends pages without a session to `/login?next=…` and answers `401` on their API
routes; state-changing requests whose `Sec-Fetch-Site`/`Origin` is another site get `403` (CSRF), on top of
the SameSite cookie. An operator's audit actor is derived from that session.
The web endpoint rejects requests larger than 50 MB with 413.

`GET /seal/{id}/file` — sealed file to download: DICOM with patient tags removed (pixels unchanged) / PNG with `medseal_uid` chunk (pixels unchanged; every other text chunk and EXIF removed). **SEC-01:** requires a device bearer token *or* the admin session (`401` without one); the site forwards a personal session (administrator or operator of the owning hospital).
**For the demo, verify the downloaded file** — a PNG that never went through `/seal` has no `medseal_uid` and can still match by content.

`GET /seals?limit=50` — latest seals (same shape as the `POST /seal` response, without `seal_ms`). Administrators see all rows. Active devices see only their own seals, even within one hospital.
`GET /ledger/check` (public, counts and ids of inconsistent records) → `{ "ok": true, "entries": 12, "broken": [], "anchors_checked": 12, "anchor_mismatch": [] }` — walks the hash chain and (CRY-03) re-verifies every root-signed external anchor; `broken` lists rows whose stored content no longer matches their own `entry_hash`, `anchor_mismatch` lists row ids whose anchored `head_hash` no longer matches — this is what catches a full, internally-consistent chain rewrite that `broken` alone cannot.

## Verify
Verification is public. The rendered preview is derived exclusively from the uploaded file.
Only administrators and signed-in users of the issuing hospital see the device, seal ID, recovered
UID and seal timestamp. Other callers receive null device and seal ID, the submitted UID and no timestamp.
`POST /verify` — form: `file`
```json
{ "status": "authentic | tampered | unsigned | forged",
  "uid": "…", "device": "KT-01", "seal_id": 12,
  "changed_tiles": [[64,16],[64,32]], "tile": 32,
  "matched_by": "uid | content | null",
  "warning": "device_revoked_later",
  "patient_check": "matched | mismatch | not_available",
  "sealed_at": "2026-09-26T10:00:00Z",
  "blockchain": { "status": "anchored", "block": 6712345, "time": "2026-09-26T10:10:12Z",
                  "tx_hash": "0x…", "tx_url": "https://sepolia.etherscan.io/tx/0x…", "chain_id": 11155111 },
  "verify_ms": 1.1,
  "preview_png": "base64…",
  "detective": { "probability": 0.87, "experimental": true },
  "shield": { "attack_suspected": false, "score": 1.64, "threshold": 2.928 },
  "analysis": { "status": "done", "risk": "medium", "experimental": true, "threshold": 0.6,
                "findings": [{ "pathology": "Pneumonia", "probability": 0.74 }],
                "referrals": [{ "specialty": "pulmonology", "urgency": "soon", "pathologies": ["Pneumonia"] }] },
  "note": "Final decision is made by the doctor." }
```
- `changed_tiles`: `[y, x]` of the top-left corner of each changed tile, in original image pixels; tile size is `tile`. `preview_png` already has red-outer/white-inner boxes drawn on them (visible in greyscale mode too; preview is scaled down to max 1024 px).
- `unsigned`: `uid`, `device`, `seal_id`, `tile` are `null`.
- `forged`: extra field `reason` = `ledger_entry_modified | bad_signature | device_revoked | unknown_device | untrusted_device | blockchain_mismatch` (**CRY-02**: `untrusted_device` = the device has no valid root-signed certificate — a forged device row or a swapped public key). `changed_tiles` is empty (tiles are not compared against an untrusted record).
- **CRY-01 patient binding:** `patient_check` compares keyed hashes of `PatientID`, `PatientName` and `PatientBirthDate` with the ones the seal was made with. `"mismatch"`: a field present on both sides differs, the response is `status: "tampered", reason: "patient_mismatch"` even though every pixel is untouched. `"matched"`: both sides have the same fields and all agree. `"not_available"`: the patient is **not confirmed** (no patient tags on the upload, one side has a field the other lacks, no `MEDSEAL_PATIENT_SALT`, a PNG, or a seal older than `sig_version` 3 checked against a file with a name). The image itself can still be `authentic`; clients must show both facts. `POST /seal` and STOW answer `409` when the image is already sealed for a different patient.
- **CRY-02 migration:** `warning` can also be `"device_not_certified"` (only when `MEDSEAL_REQUIRE_DEVICE_CERT=0`; a seal from an as-yet-uncertified device that would otherwise be `untrusted_device`).
- **IMG-05:** for a DICOM whose `Modality` is not `CR`/`DX` (e.g. a CT slice), `detective` and `shield` are both `null` and the response carries `"ai_note": "not_applicable"` — the bundled models are chest X-ray only and must not silently score images outside that domain.
- `sealed_at` (on `authentic`/`tampered`): when the image was sealed — together with `device` it exposes a replayed old image (threat T6).
- `blockchain` (docs/BLOCKCHAIN.md): `null` when anchoring is off on the backend or the image is `unsigned`. Otherwise `status` =
  - `anchored` — the ledger entry matches the Merkle root stored on-chain (read from the chain, not our DB); `block`, `time` (on-chain block time), `tx_hash`, `tx_url` (explorer link, `null` on a local chain), `chain_id`.
  - `pending` — sealed after the last batch; anchored within ~10 min (`POST /anchors/run` in the demo).
  - `unavailable` — the chain could not be reached; the seal check above still stands.
  - `mismatch` — **critical**: our database was rewritten after anchoring (`detail: "proof_missing"` if the proof itself was deleted). Always comes with `status: "forged"`, `reason: "blockchain_mismatch"`, even when every local check passed — an insider with the database and the device keys can fool those, not the chain. Show the Etherscan link: the original fingerprint and time are there.
- `tampered` can also carry `reason: "metadata_changed"` + `changed_meta: [tag names]` when a display-affecting DICOM tag (RescaleSlope/Intercept, WindowCenter/Width, Laterality, PixelSpacing, ...) was edited without touching any pixel — those tags never touch tile hashes, so they are bound into the signature separately (P0-5).
- `warning` (optional, on `authentic`/`tampered` only) = `device_revoked_later`: the device was revoked **after** this particular seal was made, so the seal itself is still trusted — revocation is not retroactive. A seal made at/after the device's `revoked_at` is `forged`/`device_revoked` instead, not a warning.
- **P1-03 content-based recovery.** `matched_by` = `"uid"` (the normal case: the record was found by the image's own ID), `"content"` (the ID was missing, stripped or replaced — the record was found instead by comparing pixels against every previously sealed image of the same shape/dtype), or `null` (`unsigned` only — no match at all). On a `"content"` match: all tiles and metadata identical → `authentic` + `warning: "seal_id_missing"` (an untouched image whose ID chunk was dropped, e.g. by a re-save that strips PNG text chunks); anything different → `tampered` + `reason: "seal_id_removed"` + `changed_tiles` computed against the matched record. `POST /seal` also refuses (`409`) to seal an ID-less image that is a partial (not exact) content match of something already sealed — that would otherwise let an attacker strip the ID, edit the image, and get a brand-new "clean" seal for a forged derivative.
- `detective` key is present only when `status == "unsigned"` (a sealed image is checked by the seal, exactly). `detective` / `shield` are `null` when the AI is off (`MEDSEAL_AI=0`, torch not installed, detective not trained) — the UI must handle `null` for both.
- `detective.probability` = chance the image was edited (0..1). The public verification response intentionally does not include Grad-CAM/heatmap output; it remains available to training evaluation code only. `experimental` is currently always `true`: the detector has not been validated on real, non-synthetic forgeries. ~50 ms; the first call after startup ~1 s.
- `shield` runs on every status, including `authentic`: the seal proves where the image came from, the shield checks whether its pixels carry an adversarial attack (an attacked image can be sealed too).
- `shield.score` is a normalised distance. `attack_suspected = score > 2.928`. The v2 false alarm rates on separate 300 px and 1024 px samples are 0.32% and 14.4% respectively. See [measurements](ARCHITECTURE.md). AI features are intended only for chest X-rays.
- `study` (form field, default `chest_xray`; also returned) — `chest_xray` | `breast_ultrasound` | `endoscopy` | `eeg`: picks the AI model only, the seal verdict never depends on it. Unknown value → 422. For the last three the detective is `null` (it knows X-rays only), `shield` is calibrated per model, and `analysis.quality` = `{n_test, split, findings: {name: {auc, sensitivity, specificity, …}}}` carries the measured held-out numbers. A DICOM is read only if its Modality fits (`US`, `ES`); EEG is a PNG rendered from an 8 s, 18-channel signal (`research.render_eeg`). Extra specialties: `gastroenterology`, `neurology`. Echocardiography and CT are not implemented.
- `analysis` — AI reading of the X-ray (18 torchxrayvision pathologies) and a referral hint (`app/ai/analysis.py`). **Only for a trusted image**: status `authentic` and the shield saw no attack; otherwise `{"status": "blocked", "reason": "tampered" | "forged" | "unsigned" | "attack_suspected" | "shield_unavailable"}` — a forged or attacked image must never turn into a diagnosis. `null` when the AI is off or not applicable (same as `shield`).
  - This field remains for API compatibility. At a threshold of 0.6 the experiment flagged 17% of NIH images labelled No Finding. The main UI omits findings and referrals.

## Blockchain anchoring
`GET /anchors` → `{ "enabled": true, "pending": 3, "anchors": [ {id, root, count, tx_hash, tx_url, block, chain_id, onchain_index, status, created_at}, … ] }` (newest first; `enabled: false` = anchoring off).
`POST /anchors/run` — admin session. Resumes any encrypted pending batch first, otherwise anchors new intact seals and waits for confirmation (local chain: instant; Sepolia ~15 s). → `{ "anchored": 5, "anchor": {…} }` or `{ "anchored": 0, "anchor": null }`; `503` if anchoring is off or the chain is unreachable (sealing and verifying keep working).

## Audit log
`GET /audit?limit=200&action=seal` — admin or auditor session. Newest first: `[{id, at, action, actor, target, result, ip}]`.
`action` = `seal | verify | device_create | device_revoke | anchor | auth_failed`; `actor` = `admin`, `device:<name>`, `anonymous`, `inbox:upload|folder`, `patient-qr`, `scheduler`. There is no endpoint that changes or deletes audit rows.

## Automation (no clicks)
Set `MEDSEAL_WATCH_HOSPITALS` to a JSON mapping such as `{"east":"Alpha","west":"Beta"}`. Each mapped directory contains the two folders below. Other directories and symbolic links are ignored. In development, no map selects the single demo hospital. In production, an empty map disables folder processing. Register a certified gateway with the exact configured name per hospital first.

Folders (backend setting `MEDSEAL_WATCH_DIR`, default `data/watch`), polled every 2 s while the backend runs (`MEDSEAL_WATCH=0` turns it off):
- `scanner/` — the X-ray machine drops files here → sealed by the gateway device `Shlyuz-Auto` → sealed copy moved to `incoming/`.
- `incoming/` — images arriving at the doctor → verified → inbox. Done files go to `<folder>/processed/`, unreadable ones to `failed/`.

`GET /automation` → `{watching, scanner_dir, incoming_dir, interval_s, gateway, sealed, verified, failed, last_event: {at, text} | null, warmup}`
`POST /automation/run` → process both folders now → `{sealed, verified}`

## DICOMweb Store Instances

`POST /dicom-web/studies` or `POST /dicom-web/studies/{StudyInstanceUID}` accepts a binary STOW-RS subset. Use the active certified gateway's private bearer token, with a nonblank assigned hospital. Send up to 50 binary Part 10 files as `multipart/related; type="application/dicom"; boundary=...`, each part `Content-Type: application/dicom`, maximum 50 MiB for the entire request. Only supported single-frame grayscale images are accepted. The service seals each file, stores the processed copy, and verifies it into that hospital's inbox. An existing seal on a different device is a conflict. Repeating the same request after completion does not add another item.

The response is `application/dicom+json`. `00081199` lists successful SOP references and `00081198` failed ones. HTTP 200 means all accepted, 202 mixed, 409 none accepted. Malformed framing gives 400, size overflow 413 and unsupported media 415. A batch is processed per instance. Check failure sequences before retrying. This endpoint does not provide QIDO/WADO, whole-study archival, multiframe decoding or bidirectional integration. Keep the original in the PACS.

For [Orthanc's DICOMweb plugin](https://orthanc.uclouvain.be/book/plugins/dicomweb.html) set `DicomWeb.Servers.medseal.Url` to `https://<host>/backend/dicom-web/` and its `HttpHeaders.Authorization` to the gateway bearer credential. Set `StowMaxInstances` and `StowMaxSize` within the above limits. Use `POST /dicom-web/servers/medseal/stow` on Orthanc with `{"Resources":["<Orthanc instance id>"]}`. Protect the Orthanc configuration and logs.

## Inbox (doctor)
`POST /inbox` — multipart, field `files` (repeat, max 50) → the new items, most urgent first. The
frontend's batch-check flow posts one file at a time (same endpoint, one-element `files` each call)
so it can show real per-file progress and bucket results as they land, instead of waiting for the
whole batch in one request.

`GET /inbox?limit=200&offset=0&severity=&reviewed=&since=&until=` →
```json
{ "counts": { "danger": 0, "warning": 1, "ok": 4, "total": 5 },
  "volume": { "today": 5, "week": 5, "all": 5 },
  "items": [ /* item, see below */ ] }
```
- `counts` are over **unreviewed** items only (the doctor's actual work queue); order: unreviewed, then danger → warning → ok, then newest.
- `volume` is a raw activity count (checks that finished, any severity) for the summary tiles — today (last 24h), this week (last 7d), all-time.
- `since`/`until` — plain `YYYY-MM-DD`, inclusive, filtering on `received_at`; `422` for anything else. `offset`/`limit` — plain pagination, `limit` capped at 500.

`GET /inbox/{id}` → item + `result` (the full `/verify` response, or `{error}` for unreadable files) · `POST /inbox/{id}/review` → item with `reviewed: true`.
```json
{ "id": 7, "file_name": "patient_A.png", "source": "upload | folder", "received_at": "…",
  "status": "authentic | tampered | unsigned | forged | error", "severity": "danger | warning | ok",
  "reasons": ["tampered" | "forged" | "attack_suspected" | "unsigned" | "unreadable" | "device_revoked_later"],
  "reviewed": false, "device": "Shlyuz-Auto", "changed_tiles": 0, "detective_probability": null, "risk": null, "error": null }
- `risk` = `analysis.risk` of the check (`high` / `medium` / `none`), `null` when the image was not read (not trusted, AI off). Shown next to the severity; it does not change the order.
```
- danger = tampered / forged / shield attack / unreadable; warning = unsigned (detective gives a probability) or device revoked later; ok = authentic and shield quiet.

`GET /inbox/{id}/pdf?lang=uz|ru|en` → one-page PDF report for this check (same content as the detail
view: status, severity, reasons, device, changed tiles, detective probability, the rendered preview
with its red boxes, and the doctor-decides note).
`POST /inbox/batch-pdf?lang=uz|ru|en` — body `{ids: [7, 8, 9]}` (max 50) → one PDF, one page per id, in
the given order. `404` if any id does not exist (nothing is generated for a partially-valid batch).

## Client cabinet (hospital/clinic, org-level)

A separate role from the doctor: an org-level login for the hospital that owns the devices, not for
one doctor. Scoped to exactly one `hospital` string (the same free-text value already stored on
`Device.hospital` and `Passport.organisation`) — a client account can only ever see its own
organisation's devices, stats, alerts and passports.

`POST /clients` — admin session, body `{hospital}` → `201` `{id, hospital, created_at, token}` — the
bearer token is returned **only in this response**; only its sha256 is stored, exactly like a device
token (`POST /devices`). `409` if a client account for that hospital already exists.

Every endpoint below requires `Authorization: Bearer <client token>`, or the admin session **plus**
`?org=<hospital>` (the admin session may inspect any organisation, but must name it — it never
defaults to "everything"). `401` without a valid token, `400` for the admin session with no `org`.

`GET /client/devices` → `[{id, name, revoked, certified, created_at, last_seal_at, seal_count}]` — this
organisation's own devices only. `certified` = the device has a valid root-signed certificate (CRY-02).

`GET /client/stats` →
```json
{ "hospital": "…",
  "devices": { "total": 3, "active": 2, "revoked": 1, "certified": 2 },
  "seals": { "today": 4, "7d": 21, "total": 130 },
  "verifications": { "total": 40, "by_result": { "authentic": 35, "tampered": 3, "forged": 2 } } }
```
`verifications` counts only checks of this organisation's **own** sealed images (joined on the seal's
`uid`) — a doctor elsewhere checking someone else's image never counts toward these numbers.

`GET /client/alerts?limit=50` → `[{at, seal_id, uid, device, result, shield_flag}]` — newest first, only
non-`authentic` outcomes for this organisation's own sealed images (tampered / forged checks elsewhere).

`GET /client/passports` → same summary shape as `GET /passports`, filtered to
`Passport.organisation == hospital`. Issuing a passport (`POST /passport`, admin-only) still sets
`organisation` explicitly — matching a client account's hospital name is what makes it visible here.

## Public QR check (patients, no login)
`POST /seal` also returns `check_token` (random, not the seal id). Frontend page: `/check/{check_token}`.
`GET /check/{token}` → `{status: "valid" | "warning" | "invalid", reason, hospital, device, sealed_at, shape}` — no image, no patient data. 404 unknown token.
`POST /check/{token}` — form `file` → `{status: "authentic" | "tampered" | "forged" | "unsigned" | "mismatch", reason, changed_tiles, preview_png}` (`mismatch` = a different image than the one behind this QR).
`GET /check/{token}/qr.png?url=<the check page URL>` → QR PNG (url must be http(s) and contain the token).

## Models
`GET /models` → `[{id, name, version, source, intended_use}]` — created on startup: the torchxrayvision DenseNet (first) and the research models of `app/ai/studies.py` (breast ultrasound, endoscopy, EEG). Each of them can be crash-tested.

## Crash test
`POST /crash-test` — admin session — `{model_id, n_images: 50, eps: [0.5,1,2,4], method: "fgsm" | "pgd"}` → `202 {job_id}`
- **P1-04:** admin-only (`401` without the admin session) — the frontend calls its own `POST /api/crash-test` route handler
  (the signed-in admin's session forwarded), never the backend directly. Reading endpoints below stay public.
- Defaults as shown; `n_images` 1–200, each eps in (0, 16] pixel units. Errors: 404 unknown model, 400 not a built-in model, 422 bad input, 503 AI modules not installed or this research model not trained here (`scripts/train_research.py`).
- One job runs at a time, across every process (`409` while one is queued or running); 50 images with PGD take
  ~80 s on a laptop CPU. Poll `GET /crash-test/{job_id}` every ~1 s: `status` is `queued | running | done | error`.
  The job lives in the `crash_tests` row (app/jobs.py), so any API worker answers; a job whose worker stops
  heartbeating for 2 min becomes `error` ("Job was interrupted").

`GET /crash-test/{job_id}` while running:
```json
{ "job_id": 3, "model_id": 1, "created_at": "2026-09-25T10:00:00Z",
  "status": "queued | running | error", "progress": 0.6, "error": "only when status = error" }
```
when done:
```json
{ "job_id": 3, "model_id": 1, "created_at": "…", "status": "done", "progress": 1.0,
  "n_requested": 50, "n_images": 50, "protocol_compliant": true,
  "method": "pgd", "pathology": "Pneumonia", "data": ["nih/normal"],
  "eps": [0.5, 1, 2, 4],
  "flip_rate": {"0.5": 0.32, "1": 0.98, "2": 1.0, "4": 1.0},
  "n_images_reverse": 50, "data_reverse": ["nih/findings"], "score_basis": "worst_direction",
  "flip_rate_reverse": {"0.5": 0.4, "1": 1.0, "2": 1.0, "4": 1.0},
  "psnr": {"0.5": 54.7, "1": 50.0, "2": 47.9, "4": 45.0},
  "example": { "eps": 1, "before_png": "base64…", "after_png": "…", "before_score": 0.08, "after_score": 0.93 },
  "robustness_score": 0.2,
  "duration_s": 79.7 }
```
- `eps` always contains `1` (added if missing): the score is `round(10 × (1 − max(flip_rate["1"], flip_rate_reverse["1"])), 1)` — the worse of the two directions (review round 1; `score_basis: "healthy_to_sick"` when no sick images were available and only `flip_rate` counts).
- `flip_rate_reverse` / `n_images_reverse` / `data_reverse`: the same attack on images the model reads as sick (`nih/findings`), pushing them to healthy — hiding a finding. `null` / `0` when none were available.
- `flip_rate` / `psnr` keys are eps formatted without trailing zeros (`"0.5"`, `"1"`, `"2"`). PSNR in dB: > 40 means the noise is invisible to the eye.
- X-ray model: images are adult chest X-rays (NIH) the model reads as healthy; `data` lists the folders they came from (`nih/normal`, or `samples` when the dataset is not downloaded); a "flip" = the attack pushed the Pneumonia score above 0.5.
- Research models: images are that model's held-out test set (`research/<study>/test`) and `pathology` is its first finding (`Breast malignancy`, `Polyp`, `Seizure activity`). Same protocol and score.
- `n_requested` vs `n_images`: fewer images than requested may have been available/healthy — always show both, never just the smaller number silently.
- **P1-04** `protocol_compliant` = `method == "pgd" and n_images >= 50 and 1 in eps and n_images_reverse >= 20` (protocol v2: both directions) — the exact rule `POST /passport` enforces (see below). A job below this bar can still be inspected but cannot become a passport.
- A job interrupted by a server restart returns `status: "error"`.

`GET /crash-tests?model_id=1` → finished tests, newest first, same fields as "done" but without `example`.

## Passport
`POST /passport` — admin session — `{model_id, crash_test_id?, organisation?}` → `201` passport JSON
- **P1-04:** admin-only (`401` without the admin session) — the frontend calls its own `POST /api/passport` route handler,
  same as crash tests above. A passport with an organisation is visible only to an administrator
  or a personal session of that organisation (also enforced on PDF and list). Public reports omit
  the organisation. The fingerprint validation endpoint is public and returns no report.
- `crash_test_id` defaults to the model's latest finished crash test. `organisation` = responsible organisation (free text, may be empty).
- Errors: 404 unknown model / crash test of another model, 409 no finished crash test yet, **409 crash test does not meet
  the passport protocol** (`PROTOCOL = {method: "pgd", min_images: 50, eps_required: [1], min_images_reverse: 20, version: 2}` — see `protocol_compliant` above;
  message states what was required vs what the crash test actually had).
- A passport is frozen at issue time: later seals, verifications or crash tests do not change it. Issue a new one to refresh.

`GET /passport/{id}` → passport JSON · `GET /passports?model_id=1` → summaries `[{id, created_at, organisation, verdict, conditions, model, robustness_score}]`, newest first
`GET /passport/{id}/pdf?lang=uz|ru|en` → one-page A4 PDF (download; `Content-Disposition: attachment`). Default `uz`.
`GET /passport/{id}/verify` (public) → `{"valid": bool, "fingerprint": "…"}` — see CRY-04 below.

```json
{ "id": 1, "created_at": "2026-09-25T06:33:20Z", "organisation": "Namangan viloyat shifoxonasi",
  "model": { "id": 1, "name": "torchxrayvision DenseNet121", "version": "densenet121-res224-all", "source": "https://…", "intended_use": "…" },
  "robustness": { "score": 0.2, "formula": "10 × (1 − worst flip rate of both directions at eps = 1 px)", "crash_test_id": 1, "tested_at": "…",
                  "n_images": 50, "method": "pgd", "pathology": "Pneumonia", "data": ["nih/normal"],
                  "flip_rate": {"0.5": 0.32, "1": 0.98, "2": 1.0, "4": 1.0}, "psnr": {"0.5": 54.7, "1": 50.0, "2": 47.9, "4": 45.0},
                  "example": { "eps": 1, "before_png": "base64…", "after_png": "base64…", "before_score": 0.07, "after_score": 0.78 } },
  "clinical_validation": null,
  "shield": { "available": true, "compatible": true, "method": "max normalised L1 across median3, median2 and bits5", "threshold": 2.928,
              "false_positive_rate": 0.003, "detection_pgd_eps1": 0.9, "detection_fgsm_eps1": 0.0, "calibrated_on": "NIH ChestX-ray14 …",
              "confidence_intervals": { "detection_pgd_eps1": { "successes": 27, "n": 30, "lower": 0.734712, "upper": 0.978883 }, "false_positive_rate": { "successes": 4, "n": 1250, "lower": 0.000873, "upper": 0.008173 } },
              "directions_tested": 2, "adaptive_attack_tested": true, "adaptive_silent_success_eps1": 0.9, "bypassable": true },
  "pipeline": { "devices_active": 1, "seals": 12, "verifications": 30, "tampered_or_forged": 4, "ledger_ok": true },
  "verdict": "allowed_with_conditions",
  "conditions": ["clinical_validation_required", "shield_required", "seal_required", "doctor_decides"],
  "rules": { "allow_score": 7.0, "shield_min_detection": 0.9, "shield_max_false_alarms": 0.02 },
  "protocol": { "method": "pgd", "min_images": 50, "eps_required": [1], "min_images_reverse": 20, "version": 2 },
  "fingerprint": "a1b2c3d4e5f60718",
  "verify_url": "/api/passport/1/verify",
  "note": "Final decision is made by the doctor." }
```
- `verdict` is a research robustness assessment, not a regulatory or clinical permission. Codes remain `allowed` / `allowed_with_conditions` / `not_allowed` for API stability; display text must say what the measured thresholds mean. The current decision rules are built from `rules` and are not a clinical validation.
- `shield.detection_pgd_eps1` / `detection_fgsm_eps1` are the **worse** of the two attack directions when the calibration measured both (`directions_tested: 2`).
- `shield.compatible` = catches ≥ 90% PGD attacks at eps 1 px with ≤ 2% false alarms **(point estimate, decided under AI-01 — see `ARCHITECTURE.md`)**. `confidence_intervals` are shown next to it but do not gate `compatible`. If the shield is not calibrated: `{"available": false, "compatible": false}` only.
- `conditions` are codes; texts go in the frontend dictionary (the PDF has the same texts in `backend/app/passport/i18n.py`):
  - `clinical_validation_required` (**AI-02**) — `clinical_validation` is `null`; a research score alone cannot reach `allowed`, only `allowed_with_conditions` at best
  - `shield_required` — every image passes the MedSeal shield before the model
  - `shield_bypassable_adaptive` — an attacker who knows the shield got past it in ≥ 10% of attempts
    (`scripts/adaptive_attack.py`, worst direction, eps 1 px; `shield.adaptive_silent_success_eps1`)
  - `seal_required` — images sealed at capture and verified before the model
  - `doctor_decides` — the model only advises; the doctor makes the diagnosis
  - `retest_required` — retrain the model against attacks and re-run the crash test
- `clinical_validation`: `null`, or once populated, `{dataset, n, auc, sensitivity, specificity}`. **AI-02:** `allowed` is only reachable when this is non-null.
- `robustness.example` may be `null` (older crash tests).
- **CRY-04:** `fingerprint` (first 16 hex chars of the sha256 of the root-signed message) and `verify_url` are on every passport. `GET /passport/{id}/verify` → `{"valid": bool, "fingerprint": "…"}` — `valid: false` means the stored `report_json` no longer matches what was actually signed at issue time (e.g. edited directly in the database). Both the PDF and the passport page show the fingerprint and this path.

## Stats
`GET /stats` → `{sealed, verified, authentic, tampered, unsigned, forged, models_tested, avg_robustness}` (`avg_robustness` is `null` until a crash test has run)

`GET /health` → `{ "ok": true }`

## Changed in audit remediation

Everything below was added or changed against the pre-audit API; each item is also documented
inline above, in context. Collected here as one changelog per HYG-04.

**New auth requirements**
- `GET /seal/{id}/file`, `GET /seals` — now require a device or admin credentials. Operators can also download files from their hospital.
- `POST /crash-test`, `POST /passport` — now require an admin session.

**New/changed fields on `POST /verify`**
- `matched_by`: `"uid" | "content" | null` (P1-03).
- `warning`: added `"seal_id_missing"`, `"device_not_certified"` (P1-03, CRY-02) alongside the
  existing `"device_revoked_later"`.
- `reason` (on `forged`): added `"untrusted_device"` (CRY-02).
- `reason` (on `tampered`): added `"seal_id_removed"` (P1-03), `"patient_mismatch"` (CRY-01).
- `patient_check`: `"matched" | "mismatch" | "not_available"`, new field (CRY-01).
- `ai_note`: `"not_applicable"`, new field, `detective`/`shield` both `null` alongside it (IMG-05).
- `phi_warning`: `"burned_in_annotation"`, new field on `POST /seal` and `POST /verify` (IMG-03).
- `changed_meta`: list of changed metadata tag names alongside `reason: "metadata_changed"` (P0-5/IMG-04, tag set widened to `META_TAGS_V2` including DICOM overlay planes; v3 adds the PNG display chunks `gamma`, `chromaticity`, `srgb`, `transparency`, `icc_profile`; the default gamma 0.45455 counts as no gamma).
- `detective.heatmap_png` removed from this public response (P1-05); `detective.experimental` is now always `true`.

**`GET /ledger/check`**: response gained `anchors_checked`, `anchor_mismatch` (CRY-03); `ok`
is now `false` if either the hash chain or an anchor fails.

**`POST /passport` response / `GET /passport/{id}`**
- `clinical_validation`: `null` or `{dataset, n, auc, sensitivity, specificity}`, new field; new
  condition code `clinical_validation_required` (AI-02).
- `shield.confidence_intervals`, `shield.adaptive_attack_tested`: new fields (AI-01).
- `fingerprint`, `verify_url`: new fields; new endpoint `GET /passport/{id}/verify` (CRY-04).
- `protocol_compliant` on crash-test results, and the `409` "does not meet the passport
  protocol" refusal on `POST /passport`: new (P1-04).

**Review round 1**
- Crash test: `flip_rate_reverse`, `n_images_reverse`, `data_reverse`, `score_basis`; the score takes the worse direction; passport protocol v2 (`min_images_reverse`) — one-direction crash tests get `409` on `POST /passport`.
- Passport `shield`: `directions_tested`, `adaptive_attack_tested` (now measured), `adaptive_silent_success_eps1`, `bypassable`; condition `shield_bypassable_adaptive`. A robust (≥ 7) but unvalidated model without a shield gets only `clinical_validation_required` (no `retest_required`).
- `/ledger/check`: a v2 seal without an anchor line is an `anchor_mismatch` (deleted / truncated anchor file).
- Inbox: watched files are identified by name **and** content hash.

- `GET /audit/check` (admin) → `{"ok": bool, "entries": n, "linked": n, "broken": [ids]}`: the audit log is
  hash-chained (`prev_hash`/`entry_hash`, linked right after each commit); `broken` lists rows that were
  edited or whose predecessor was deleted.

**Personal accounts (production)** — `app/accounts.py`, `app/routers/accounts.py`
- `POST /auth/login` `{username, password, totp?}` → `{token, expires_at, user}`; `401` with one generic
  message for every failure; account locks after `MEDSEAL_LOGIN_MAX_FAILURES` (5) for 15 min; 10 attempts
  per minute per IP. Admins must send a valid TOTP code.
- The token goes in `Authorization: Bearer …` exactly like the old role tokens. Sessions expire after 12 h
  (absolute) or 30 min idle. `must_change_password: true` → every other endpoint answers `403` until
  `POST /auth/password` `{current, new}` (min 12 chars; revokes the other sessions).
- `GET /auth/me`, `POST /auth/logout`.
- Admin: `GET /users`, `POST /users` `{username, role, password, full_name?, hospital?}` (roles: admin,
  doctor, operator, auditor, client — client needs `hospital`; an admin account returns
  `mfa_provisioning_uri` once), `POST /users/{id}/deactivate`, `POST /users/{id}/reset`
  `{password, reset_mfa?}`.
- Role → access: admin = everything admin; doctor = inbox/automation; auditor = `/audit`, `/audit/check`;
  client = `/client/*` of its own hospital only. Audit actors are `user:<username>`.
- `MEDSEAL_ADMIN_TOKEN` / `MEDSEAL_DOCTOR_TOKEN` still work in development; with `MEDSEAL_ENV=production`
  the backend refuses to start while they are set. First admin: `python -m scripts.create_user`.

**Visibility.** Public verification renders the submitted file and reports integrity. Only an administrator or a personal session from the issuing hospital sees a recovered identifier, seal ID, device and seal time. An ID supplied with the image may be echoed. The public QR capability has its own disclosure rules above. The audit endpoints permit auditors as well as administrators.

### Inbox access
Every inbox operation, including both PDFs, counts, volumes and reviews, requires an administrator
or a doctor assigned to a hospital. The session fixes the hospital. An unassigned doctor gets 403,
an inaccessible item gets 404. Administrators see all rows including unassigned historical rows.
An administrator upload uses the administrator's own hospital, or remains unassigned.
Development-only MEDSEAL_DOCTOR_TOKEN is scoped to MEDSEAL_GATEWAY_HOSPITAL.
Automation requires a matching configured gateway or administrator access.
