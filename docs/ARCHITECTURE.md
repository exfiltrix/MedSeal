# MedSeal — architecture

```
Scanner ──► [Gateway: seal] ──► sealed file storage
                                     │
Doctor / AI ◄── [Verify + Shield] ◄──┘
                     │ unsigned
                     └──► [AI detective]

AI model ──► [Crash test] ──► [Passport]
```

The website uses an operator session. The API selects a certified device at that hospital. The folder gateway uses mapped directories. A physical scanner installation would require a separate integration.

## 1. Seal (deterministic crypto — no AI)

Port `reference/medseal_poc.py` (already tested: finds a 1-pixel change, rejects forged ledger, ~2 ms per 512×512 image). **The tile-hash and Merkle format below is frozen** (`tests/test_seal_core.py::test_hash_format_is_frozen`, `GOLDEN_ROOT`) — everything added after the audit remediation (signature v2, certificates, anchors, versioned metadata) is layered around it in new, versioned fields, never inside it.

1. Read pixels: `pydicom.dcmread(f).pixel_array` or `np.array(Image.open(f))` (native array — DICOM LUT/windowing and `MONOCHROME1` inversion are display-only and never touch this; see §1a).
2. Image ID (`uid`): DICOM `SOPInstanceUID`; for PNG generate a UUID and write it to a `medseal_uid` tEXt chunk.
3. Split into tiles (32×32 for images ≥ 256 px, 16×16 for smaller). For each tile:
   `sha256(f"{uid}|{y}|{x}|{shape}|{dtype}".encode() + tile.tobytes())`.
4. Merkle root over tile hashes sorted by (y, x); duplicate the last node on odd levels.
5. Sign the record with the device's **Ed25519** private key — the frozen v1 message (`root + meta_hash + uid`, `app/seal/core.py::seal`) for rows that predate the audit, or the versioned v2 header below for every new seal.
6. Store in the ledger. Each entry also stores `prev_hash` and `entry_hash = sha256(prev_hash + record)` → a hash chain, so old records can't be silently rewritten. Since CRY-03, every append is also mirrored into a signed, external anchor file (§1c) so a full in-database chain rewrite is still detected.

### Verification
1. Find the ledger record by `uid`, or by content when the ID is missing/replaced (§1b) → neither = **unsigned**.
2. `sig_version >= 2`: check the v2 signature over the canonical header (binds `created_at`, `device_id`, `meta_hash`, `patient_ref` — editing any of them without the key now fails signature verification directly, not just the hash-chain check). `sig_version < 2` (pre-migration rows): check the frozen v1 signature over `root + meta_hash + uid`. Either way, also check the device has a valid root-signed certificate (§1d), the hash-chain link (`entry_hash`), and that the device was not revoked before this seal → otherwise **forged record**, with the specific reason in the response (`bad_signature` / `untrusted_device` / `ledger_entry_modified` / `device_revoked`).
3. Recompute tile hashes of the uploaded image, compare with stored leaves → mismatches = **tampered** tiles → red-and-white boxes on a preview (visible in greyscale/accessibility mode too).
4. Compare the keyed hashes of the patient's ID, name and birth date with the sealed ones (§1e). Any difference is **tampered**/`patient_mismatch` even though every pixel is untouched.

### 1a. Display pipeline (AI + preview only, never hashing)
`imaging.display_pixels()` applies the DICOM Modality LUT (RescaleSlope/Intercept), VOI LUT when present, and inverts `MONOCHROME1` datasets, then feeds that to the preview, the shield and the detective. The seal, `changed_tiles` and the Merkle root always hash the native array from `pixel_array`/`np.array(Image.open(...))` — a display-only change (e.g. correcting the LUT) can never flip a status.

### 1b. Content-based seal recovery (P1-03)
When the uploaded image has no `uid`, or the `uid` is not in the ledger, `verify.recovery` computes a 64-bit difference hash (`dhash_hex`, on the grayscale display view, 9×8) and ranks the 5 closest sealed rows with the same `shape`/`dtype` by Hamming distance. A candidate is accepted only if at least half its tiles hash-match the upload (different X-rays share ~0% of tiles; matching blank tiles, such as the empty background of a CT slice, are left out of the count because unrelated images share them). An accepted candidate whose tiles and metadata all match returns **authentic** with `warning: "seal_id_missing"` and `matched_by: "content"`; a partial match returns **tampered**/`seal_id_removed` against that candidate. Sealing also runs this search first: an image ≥ 50% but < 100% identical to an existing seal is refused with `409` ("derived from sealed image #N"), closing the strip-ID-then-edit-then-reseal-as-new loophole. This is a linear scan over all sealed rows — fine for a demo; production would index by a dhash prefix. `dhash_hex` is stored but deliberately excluded from `record_bytes()`, so backfilling it on old rows never changes `entry_hash` or the anchor chain.

### 1c. External anchors (CRY-03)
The database alone is not a trust root: an attacker with write access to SQLite can rewrite every row and recompute a fully consistent `prev_hash`/`entry_hash` chain. After each seal, `seal/anchors.py` appends one fsync'ed, root-signed line — `{n, head_hash, at, sig}` over `b"MEDSEAL-ANCHOR-v1\n" + canonical_json(...)` — to `MEDSEAL_ANCHOR_PATH` (default `backend/anchors/anchors.jsonl`, gitignored, outside the database file). `GET /ledger/check` re-verifies every anchor's signature and that the n-th row's `entry_hash` still equals the anchored `head_hash`; a full, internally-consistent chain rewrite now shows up as `anchor_mismatch`, which a database-only hash chain could never catch on its own.

### 1d. Device keys and certificates (CRY-02)
- `devices` table: `device_id`, `name`, `public_key_hex`, `revoked`, `cert_sig_hex`.
- Private keys: in the demo, files in `backend/keys/` (gitignored) loaded only by the seal module. In production: hardware module (HSM/TPM) in the gateway.
- A **root key** (`scripts/create_root_key.py`, `backend/keys/root.{pem,pub}`, gitignored) signs a certificate over each device's `{device_id, name, hospital, public_key_hex, created_at}` at creation time. Verification loads only `root.pub` and rejects a record whose device has no valid certificate — inserting a new device row directly in the database, or swapping a device's `public_key_hex`, now fails with `forged`/`untrusted_device` instead of silently being trusted. `MEDSEAL_REQUIRE_DEVICE_CERT=0` is a migration escape hatch for old data: an uncertified device downgrades to a `device_not_certified` warning on an otherwise-authentic seal instead of `forged`. `scripts/certify_devices.py` is the one-time migration action — see root `CLAUDE.md` for the exact commands.
- In the demo the root key sits on the same host as everything else; in production it belongs offline or in an HSM, and every verifier holds only the public half.

### 1e. Patient binding (CRY-01)
Since `sig_version` 3 the signature also covers `patient_refs`: HMACs of the name and the birth date (`app/seal/patient.py`). Names are compared without case, `^` or extra spaces. A corrected spelling after sealing still counts as a change. Version 3 has its own signature prefix, so a v3 row cannot be relabelled as v2 to drop the binding. Seals of versions 1 and 2 keep their old rules and never confirm a name. What this cannot see: another person scanned under the patient's name, or a name on a paper report.

`patient_ref = HMAC-SHA256(MEDSEAL_PATIENT_SALT, PatientID)`, computed before patient tags are stripped, stored on the seal row (never the PatientID itself), empty when there is no salt or no PatientID. See "Verification" step 4 above.

## 2. AI modules

### Diagnostic model under test
`torchxrayvision`: `xrv.models.DenseNet(weights="densenet121-res224-all")`.
Input: grayscale, resized to 224×224, normalised with `xrv.datasets.normalize(img, 255)` (range ≈ [-1024, 1024]), shape `[1, 1, 224, 224]`.
Output: one score per pathology in `model.pathologies` (use "Pneumonia" for the demo).

### Other study types (`ai/studies.py`, `ai/research.py`)
Small ResNet18 classifiers trained by `scripts/train_research.py`; the study type is picked by the user and never affects the seal.
Held-out test results (full numbers with intervals: `app/ai/research_metrics/*.json`):

| Study | Finding | AUC | Sensitivity | Specificity | Shield, eps 1: PGD / FGSM | Data (commercial use allowed) |
|---|---|---|---|---|---|---|
| Breast ultrasound | Breast malignancy | 0.95 | 90% | 89% | 100% / 41% | BreastMNIST, CC BY 4.0 |
| Endoscopy | Polyp | 1.00 | 100% | 92% | 100% / 58% | HyperKvasir, CC BY 4.0 |
| Endoscopy | Esophagitis | 0.96 | 94% | 91% | 100% / 58% | HyperKvasir, CC BY 4.0 |
| Endoscopy | Ulcerative colitis | 1.00 | 100% | 90% | 100% / 58% | HyperKvasir, CC BY 4.0 |
| EEG | Seizure activity | 0.81 | 62% | 89% | 100% / 90% | CHB-MIT windows, CC BY 4.0 |

Limits, to be said aloud:
- Research models, no clinical validation. Ultrasound and endoscopy sets publish no patient IDs, so the split is by image and the numbers may be optimistic; EEG is split by patient, and its lower numbers are the realistic kind.
- EEG is read as a picture that MedSeal draws from an 8 s, 18-channel signal, not from a screenshot of another program or an EDF file.
- Their shield catches PGD but misses many FGSM attacks (healthy → sick direction above; the passport shows the worse direction). The adaptive attack was not run on them.
- Echocardiography and CT are **not** implemented: the open sets we checked do not allow commercial use or state no licence.

### Crash test (`ai/attacks.py`)
- FGSM targeted: `x_adv = x + eps * sign(∇x score["Pneumonia"])`, clamp to valid range.
- PGD: 10 steps of FGSM with step `eps/4`, projected to the eps-ball.
- eps grid in pixel units of 0–255: `[0.5, 1, 2, 4]` → multiply by `2048/255` in normalised units.
- Measure the fraction of decisions that change, separately in each direction. Score = `10 × (1 − worst flip rate at ε=1)`. A passport requires PGD, ε=1, ≥50 forward and ≥20 reverse examples on the built-in DenseNet121.

### Shield v2 (`ai/shield.py`)

For chest X-rays the model receives 224×224 pixels. Compare the original DenseNet logits with each filtered version (3×3 median, 2×2 median, 5-bit quantisation). Divide the L1 distances by 4.0786, 2.8016 and 12.4374 respectively. An alert means their maximum exceeds **2.928**, the 99th percentile on 1,250 NIH images. The frozen calibration and attack counts are in `app/ai/shield_calibration.json`.

| Evaluation at ε=1 | Add a finding | Hide a finding |
|---|---|---|
| PGD detected among successful flips | 29/29 | 27/30 |
| FGSM detected among successful flips | 17/21 | 0/27 |
| Adaptive attack, silent successes among all attempts | 19/30 | 27/30 |

The passport uses the worse direction and reports uncertainty. `compatible` uses point estimates of PGD detection ≥90% and false alarms ≤2% on the calibration distribution. The adaptive test optimised against both model and shield. Its worst silent success rate was 90%. A positive compatibility flag does not establish clinical safety.

### Resolution check (25 December 2026)

- Held-out NIH at 300 px, **4/1,250** alerts (0.32%). The stored rounded rate is 0.003.
- Unmodified 1024×1024 DICOM files from the [2018 RSNA Pneumonia Detection Challenge](https://www.rsna.org/artificial-intelligence/ai-image-challenge/rsna-pneumonia-detection-challenge-2018), **72/500** alerts (14.4%, exact 95% binomial interval 11.44–17.79%). No attacks were added. This measures false alerts about tampering, independent of clinical findings. Source images overlap NIH by design. This is a transfer check, without clinical validation or threshold tuning. Image resolution, encoding and case mix all vary. Do not attribute the difference to resolution alone.
- Reproduce from `backend` with `.venv/bin/python -m scripts.evaluate_rsna /path/to/pneumonia-challenge-dataset-adjudicated-kaggle_2018.zip`. Sort all 30,000 DICOM entries by name, sample 500 without replacement with Python seed 20261225 and run the production display pipeline and `shield.check`. Only aggregate results are reported.
- Image data courtesy of the [NIH Clinical Center](https://nihcc.app.box.com/v/ChestXray-NIHCC), Wang et al., *ChestX-ray8*, CVPR 2017. [RSNA annotations and dataset description, Shih et al., 2019](https://doi.org/10.1148/ryai.2019180041). Follow the [challenge terms](https://www.rsna.org/-/media/files/rsna/education/ai-resources-and-training/ai-image-challenge/pneumonia-detection-challenge-terms-of-use-and-attribution.pdf).

### Detective (`ai/detective.py`) — for unsigned images
- ResNet18, 224×224, trained on NIH and synthetic edits. Held-out AUC 0.929 on 500 real and 500 synthetic examples (`detective_metrics.json`). The public endpoint omits heatmaps.

## 3. Versioned metadata and de-identification (IMG-03, IMG-04)

- `meta_fields(image, version)` binds display-affecting metadata into the signed message via
  `meta_hash`, so it can't be edited independently of the pixels. `META_TAGS` (v1) is the
  original small set; `META_TAGS_V2` adds `VOILUTSequence`, `ModalityLUTSequence`,
  `PresentationLUTShape`, `ImageOrientationPatient`, `PatientOrientation`,
  `ImagerPixelSpacing`, `NumberOfFrames`, `BurnedInAnnotation`, `StudyDate`,
  `AcquisitionDate`, and every element in the overlay-plane groups `0x6000`–`0x60FF` (canonical
  JSON of sequence items, so a fake finding drawn as an overlay is caught even though it never
  touches `PixelData`). `seals.meta_version` records which set a row was signed against; v1 rows
  keep verifying with the v1 set forever, v2 rows with v2.
- **v3 (current, review round 1):** DICOM as v2; PNG additionally binds the chunks that change how a
  viewer renders the same pixels — `gAMA`, `cHRM`, `sRGB`, `tRNS` (values) and `iCCP` (sha256 of the
  profile). Before v3 a `gAMA`/ICC chunk added after sealing re-rendered the image while `/verify`
  still said `authentic`. The fields are read from the sealed copy itself, which keeps all of
  these chunks (`imaging.with_display_chunks` writes back the ones Pillow drops), so it renders like the
  upload and both the copy and the untouched original verify as `authentic`. `gAMA` 1/2.2
  (0.45455) is compared as "no gamma" (`comparable_meta`): PNG tools add and drop it silently. PNGs
  sealed before this fix lost any other `gAMA`/`cHRM`/`sRGB`: their copy verifies, but the original
  still reads `tampered`.
- PNG de-identification: the sealed copy keeps only the `medseal_uid` text chunk; every other
  `tEXt`/`iTXt`/`zTXt` chunk and EXIF is dropped (T12 — PNG exports carry patient names there).
- De-identification (`strip_patient_tags`) removes every element with VR `PN` recursively
  through sequences, plus `AccessionNumber`, `InstitutionName`, `InstitutionAddress`,
  `InstitutionalDepartmentName`, `ReferringPhysicianName`, `PerformingPhysicianName`,
  `OperatorsName`, `PhysiciansOfRecord`, `RequestingPhysician`, `StudyID`,
  `DeviceSerialNumber`, `StationName`, and private tags. **Deliberate deviation from DICOM
  PS3.15's Basic Profile: every UID is kept**, because `SOPInstanceUID` is the seal's own image
  identifier — removing it would break the seal, not protect the patient. If
  `BurnedInAnnotation == "YES"`, seal and verify responses carry `phi_warning:
  "burned_in_annotation"` (the pixels themselves may still show a name; MedSeal cannot inspect
  pixel content for PHI).

## 4. Data model (PostgreSQL in production, SQLite for the offline demo)

Schema owner: Alembic (`backend/migrations`, applied on startup by `app/db.py`); `tests/test_migrations.py`
keeps it equal to `app/models.py`. On PostgreSQL `ledger.append` takes `pg_advisory_xact_lock` so several
workers cannot fork the hash chain; `scripts/migrate_sqlite_to_postgres.py` moves a demo database over and
verifies the chain and the external anchors on arrival.

| Table | Columns |
|---|---|
| devices | id, name, hospital, public_key_hex, revoked, cert_sig_hex, created_at |
| seals | id, uid, device_id, created_at, shape, dtype, tile, leaves_json, root_hex, sig_hex, sig_version, meta_hash_hex, meta_json, meta_version, patient_ref, phi_warning, dhash_hex, prev_hash, entry_hash, file_name |
| anchors | id, batch_root_hex, count, tx_hash, block_number, chain_id, onchain_index, status, created_at — one row per confirmed on-chain batch (docs/BLOCKCHAIN.md) |
| seal_anchors | id, seal_id, anchor_id, proof_json — kept out of `seals` so the ledger stays append-only |
| audit_log | id, at, action, actor, target, result, ip — insert/list only (docs/SECURITY.md) |
| verifications | id, uid, result (authentic/tampered/unsigned/forged), changed_tiles_json, detective_prob, shield_flag, created_at |
| models | id, name, version, source, intended_use |
| crash_tests | id, model_id, n_images, results_json, robustness_score, created_at |
| passports | id, model_id, crash_test_id, verdict, conditions (JSON codes), organisation, report_json (frozen snapshot), signature_hex, created_at |

Alembic upgrades existing databases. A PostgreSQL transaction lock covers migrations and seeding on a single connection. Revision 0007 adds the inbox hospital, leaving unassigned legacy items visible only to admins. Revision 0008 deduplicates the built-in model. Revision 0009 stores one encrypted pending submission. The worker commits the signed transaction and ordered leaves before broadcast, then resumes by transaction hash after a lost receipt.

## 5. Performance targets
Seal/verify < 50 ms per image; shield < 1 s; crash test 50 images < 2 min on CPU.

## 6. Known limitations

- **Demo root key on the same host.** The trust root that signs device certificates and anchors
  lives in `backend/keys/root.pem` next to everything else. Production needs it offline or in an
  HSM, with verifiers holding only `root.pub`.
- **O(n) content-based recovery.** §1b scans every sealed row's `dhash_hex` linearly. Fine at
  demo scale; production would index by a dhash prefix (e.g. a bucketed/LSH index).
- **Concurrency.** PostgreSQL advisory locks serialize ledger appends, startup and blockchain batches. Jobs use database state. Use a single background worker. In-memory folder counters and request quotas remain local to each process.
- **Request limits.** `MEDSEAL_RATE_LIMIT` defaults to 120 per minute per client IP for POST and expensive GET requests. Nginx also limits login and direct API traffic. Only trusted peers may supply a forwarded address.
- **Merkle tree has no leaf/node domain separation.** The frozen format hashes leaves and
  internal nodes the same way (no distinguishing prefix byte), which is a known weakness in some
  Merkle constructions (a second-preimage style leaf/node confusion). The tile-hash and Merkle
  format is frozen (`GOLDEN_ROOT`) and deliberately not changed here; a future tile-format v2
  would be the place to fix this, versioned the same way `sig_version`/`meta_version` are.
- **Shield limitations.** The adaptive attack and full-resolution measurements above show why the shield is advisory. The clinical analysis field is experimental and hidden from the main demo. At 0.6, 17% of NIH images labelled No Finding had a finding in the original experiment (`app/ai/analysis.py`).
- **Detective is not validated on real forgeries.** Trained and measured only on synthetic
  edits; `experimental: true` is hardcoded and the passport/UI never treat it as more than a
  probability.
