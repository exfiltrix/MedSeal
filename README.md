# MedSeal

**A seal and an antivirus for medical images: we prove an X-ray or CT scan is authentic, and that the AI reading it cannot be fooled.**

*Muhr va antivirus tibbiy tasvirlar uchun. · Печать и антивирус для медицинских снимков.*

National AI Hackathon (Namangan, 2026) · track "Medicine" · official task №6 — ethics and safety standards for AI that reads X-ray and CT.

Полное описание проекта на русском: [docs/PROJECT.md](docs/PROJECT.md) · что изменилось: [docs/CHANGES.md](docs/CHANGES.md)

## The problem

- Fake tumours can be injected into or removed from CT scans; unwarned radiologists and a screening AI were fooled almost every time (CT-GAN, USENIX Security 2019).
- When not warned, only 41% of radiologists spotted AI-generated X-rays (*Radiology*, 2026). The authors recommend cryptographic signatures at capture.
- Invisible noise can flip a medical AI's diagnosis (adversarial attacks).
- Uzbekistan is rolling out AI for chest X-ray and CT; task №6 says the safety standard for it is missing.

## What MedSeal does

| Module | What it gives | Certainty |
|---|---|---|
| **Seal** | Signs an image at capture: tiles → SHA-256 → Merkle root → Ed25519 signature → append-only ledger | exact (cryptography) |
| **Verify** | Before a doctor or an AI sees an image: *authentic* / *tampered* (down to the 32×32 tile) / *unsigned* / *forged record* | exact |
| **Blockchain anchor** | Every 10 min the ledger's Merkle root goes to a smart contract: nobody — a hacker, the hospital or us — can rewrite the history of seals | exact |
| **AI detective** | For unsigned images: probability that the image was edited (ResNet18) | probability |
| **AI shield** | Flags adversarial noise before the image reaches the diagnostic AI (feature squeezing) | warning |
| **Crash test** | Attacks a medical AI (FGSM / PGD) and scores its robustness 0–10 | measured |
| **Model passport** | One page per AI model: robustness, protection status, verdict, PDF | rules |
| **Automation** | Scanner folder → sealed automatically; incoming folder → verified into the doctor's inbox (urgent first); QR code for the patient | — |

The seal gives an exact answer; the detective and the shield give probabilities, and the UI always says so. Every AI verdict carries the note that the final decision is the doctor's. UI in Uzbek (default), Russian and English.

## Honest threat model

**What MedSeal actually protects against right now:**
- An image edited, cropped, or re-compressed after it was sealed (tile-level Merkle check).
- A ledger row edited directly in the database without the device's private key (Ed25519
  signature + hash-chain check).
- A forged device impersonating a certified device (root-signed device certificates, CRY-02).
- The image's seal ID being stripped or replaced to hide that an edited image is a derivative of
  a sealed one (content-based recovery by perceptual hash + tile overlap, P1-03).
- The whole hash chain being rewritten and re-linked consistently inside the database (external,
  root-signed anchor file outside the database, CRY-03) — and independently, the blockchain
  anchor: an insider with the database **and** the device keys can re-sign a fake and repair the
  chain, but the root anchored on-chain still remembers the original, so verification says
  *forged: blockchain mismatch*.
- A standard adversarial (FGSM/PGD) perturbation reaching the diagnostic model undetected in most
  cases (feature-squeezing shield: an ensemble of three squeezers calibrated at a 99th-percentile
  threshold, measured in both directions — adding a finding and hiding one; see the confidence
  intervals in every passport, not just the point estimate).

**What it explicitly does not protect against, and says so in the UI/PDF:**
- An attacker with the device's private key (the demo keeps it on the same host as the gateway
  simulator; production needs an HSM or a physically separate gateway).
- An adaptive attacker who knows the shield exists and optimises against it (AI-03, measured by
  `scripts/adaptive_attack.py`: at ε = 1 px 63% (healthy → sick) and 90% (sick → healthy) of such
  attacks go unnoticed). Every passport shows this number and adds the condition
  `shield_bypassable_adaptive`: the shield is a warning, not a security boundary.
- A single-step (FGSM) attack that hides a finding at ε = 1 px: the shield catches 0% of those
  (PGD in the same direction: 90%). Reported in the calibration, not hidden.
- A model that is simply bad at the clinical task: the robustness score is not a clinical
  validation. A passport can only reach `allowed` with a non-null `clinical_validation` block; a
  research-only crash test caps out at `allowed_with_conditions`.
- Anything about the AI detective beyond "experimental": it is trained on synthetic forgeries
  only (heatmap hits the actual edit in ≈4% of cases — close to chance) and is never the sole
  basis for a status shown to a user; the seal is the only certain signal.
- A doctor being wrong: every AI verdict in the UI and PDF states that the final decision is the
  doctor's.

Standard primitives (SHA-256 FIPS 180-4, Ed25519 RFC 8032) and a 12-point threat model —
[docs/SECURITY.md](docs/SECURITY.md). Every threat marked ✅ has a test that performs the attack
and checks it is caught; a test fails if a new threat is added without one
(`backend/tests/test_threats.py`). Also: append-only audit log, security headers, rate limiting,
decompression-bomb limits, secrets only in `.env`.

## Measured, not promised

| | Result |
|---|---|
| Seal / verify, 512×512 | ≈ 1 ms each (2048×2048: ≈ 16 ms) |
| Change detected | a single pixel changed by 1 |
| Shield | 0.3% false alarms on 1250 clean adult X-rays. Healthy → sick: PGD caught 100% at ε ≥ 1 px, FGSM 81% / 90% / 100% at ε 1 / 2 / 4. Sick → healthy (hiding a finding): PGD 90% / 100% / 100%, FGSM 0% / 24% / 100%. Shield-aware (adaptive) attacks: 63–90% get through at ε 1 |
| Detective | AUC 0.93 on 1000 held-out images; finds ~8 of 10 edits (all removals); 10% false alarms, at most 20% after routine processing (CLAHE, JPEG, resize…) — shown only as a probability |
| Robustness score | `round(10 × (1 − worst share of diagnoses flipped at ε = 1 px, of both directions), 1)` |

Sources: `backend/app/ai/shield_calibration.json`, `backend/app/ai/detective_metrics.json`, `backend/tests/`.
All AI numbers come from a public 300 px NIH subset (attacks: 30 images per group, so the
confidence intervals are wide); clinical X-rays are 2000–3000 px.

## How it works

```
 scanner ──► SEAL (gateway)                                     doctor / AI
             tiles → SHA-256 → Merkle root → Ed25519 ──► ledger ──► VERIFY ──► result + red boxes
                                                        │  (hash chain)  │
                                     every 10 min: batch Merkle root     ├─ shield  (every image)
                                                        ▼                └─ detective (unsigned only)
                                              MedSealAnchor contract  ◄── root read from the chain,
                                              (append-only, hashes only)   not from our database
```

- Each tile hash binds the image ID, tile position, shape and dtype: moving, cropping or swapping images is caught.
- The ledger is a hash chain; editing a row without the device key breaks the signature.
- Only hashes go on-chain — never images, never patient data. DICOM patient tags are stripped on upload.

## Quick start

Requirements: Python 3.11+ (developed on 3.14), Node.js 20+.

### Backend

```bash
cd backend
python3 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt   # requirements.txt = runtime only
export MEDSEAL_ADMIN_TOKEN=dev-admin-token         # required for /devices, /revoke, /crash-test, /passport
.venv/bin/python -m scripts.create_root_key        # once: backend/keys/root.{pem,pub}
.venv/bin/python -m scripts.create_demo_device      # once: prints a device token for the frontend
.venv/bin/uvicorn app.main:app --reload --port 8000 # Swagger: http://localhost:8000/docs
```

**Database.** Without `MEDSEAL_DB_URL` the backend uses an SQLite file (`backend/medseal.db`) — enough
for the offline demo. For anything shared, use PostgreSQL:

```bash
MEDSEAL_PG_PASSWORD=change-me docker compose up -d           # repo root: PostgreSQL 17 on localhost:5432
echo 'MEDSEAL_DB_URL=postgresql+psycopg://medseal:change-me@localhost:5432/medseal' >> backend/.env
# an existing SQLite database moves over with every id and hash, verified on arrival:
.venv/bin/python -m scripts.migrate_sqlite_to_postgres --source sqlite:///medseal.db \
    --target postgresql+psycopg://medseal:change-me@localhost:5432/medseal
```

The schema is created and upgraded on startup by Alembic (`backend/migrations`); after changing
`app/models.py`, add a revision: `.venv/bin/alembic revision --autogenerate -m "..."`
(`tests/test_migrations.py` fails if the models and the migrations drift apart). On PostgreSQL,
several uvicorn workers can seal at once: ledger appends take a database advisory lock.

Or everything for the demo in one command — local blockchain + contract + backend on :8000:

```bash
./demo.sh   # from the repo root; Ctrl+C stops all of it; port via MEDSEAL_PORT
```

### Frontend

```bash
cd by_billy/frontend
npm install
cp .env.example .env.local   # fill in MEDSEAL_DEVICE_TOKEN (from create_demo_device above)
# people sign in at /login with personal accounts; the first admin (backend/):
#   .venv/bin/python -m scripts.create_user --username admin --role admin
npm run dev                  # http://localhost:3000  (development)
```

For the demo (and for `scripts/e2e_live.sh`) run the production build instead:

```bash
cd by_billy/frontend
npm run build && npm run start   # http://localhost:3000
```

To show the product without signing in, copy the backend's `MEDSEAL_ADMIN_TOKEN` into `MEDSEAL_DEMO_ADMIN_TOKEN`
(`.env.local`) and run `npm run demo`: every page opens as the administrator. It listens on this laptop
only (127.0.0.1) and never works against a remote backend; the sign-in itself stays in the product.

`npm run start` listens on all interfaces, so a phone on the same Wi-Fi can open
`http://<your-lan-ip>:3000` (`ipconfig getifaddr en0`). The backend must allow that origin:
`MEDSEAL_CORS_ORIGIN_REGEX` already covers private `10./172.16-31./192.168.` addresses on port 3000.

Protected pages (`/seal`, `/inbox`, `/client`, `/account`, `/admin`) send anyone without a session
to `/login`; their API routes answer `401`. Without
`NEXT_PUBLIC_API_URL` and without `NEXT_PUBLIC_USE_MOCK=1`, API calls fail with an explicit
"backend is not configured" error instead of silently showing demo data.

Works offline: the blockchain runs locally (Hardhat). For a public testnet (Sepolia) put an RPC
URL and a funded key in `backend/.env` — see `backend/.env.example`.

### First-time setup order

1. `scripts.create_root_key` — creates the trust root once; refuses to overwrite an existing one.
2. `scripts.create_demo_device` — issues a device certified by that root key; prints a device
   token (shown once — copy it into the frontend's `.env.local`).
3. Set `MEDSEAL_ADMIN_TOKEN` (backend) and the matching frontend gateway/admin env vars.
4. `scripts.certify_devices` — only needed for a database created **before** device certificates
   existed (CRY-02): with `MEDSEAL_REQUIRE_DEVICE_CERT=1` (the default) an uncertified device makes
   its seals verify as `forged` / `untrusted_device`. Idempotent; prints
   `certified devices: 0` when everything is already certified, which is exactly what a fresh
   `create_demo_device` setup reports. Requires `MEDSEAL_ADMIN_TOKEN` in the environment.
5. Optional AI stack: see below.

### AI stack (shield, crash test, detective)

```bash
cd backend
.venv/bin/pip install -r requirements-ai.txt --extra-index-url https://download.pytorch.org/whl/cpu
.venv/bin/python -m scripts.fetch_samples    # data/samples: 2 X-rays + 1 DICOM + 1 JPG (~1 MB)
.venv/bin/python -m scripts.fetch_dataset    # data/nih + data/xray, ~231 MB, needed by the two below
```

`scripts.fetch_dataset` is a prerequisite, not an optional extra: `scripts.calibrate_shield` and
`scripts.train_detective` both read `data/nih` and exit with `No images in data/nih` without it.
`scripts.train_detective` takes roughly 20 minutes on a laptop CPU and writes
`weights/detective.pt` (gitignored) plus `app/ai/detective_metrics.json` (committed).

Ultrasound, endoscopy and EEG models: put the three public files named at the top of
`backend/scripts/train_research.py` into `data/research`, then run
`.venv/bin/python -m scripts.train_research breast_ultrasound` (also `endoscopy`, `eeg`; 5–10 min each). Without the
weights `/verify` still gives the seal verdict and only leaves out the AI reading.

`scripts.calibrate_shield` and `scripts.train_detective` are only needed to **re-measure**: the
shield threshold and the detective's measured quality already ship with the repository, so a
normal demo run needs neither.

### Env vars

Backend (`backend/app/config.py`, all optional with the defaults shown; `MEDSEAL_ADMIN_TOKEN`
and `MEDSEAL_PATIENT_SALT` have no default on purpose — unset means the feature they gate is
off or refuses requests, never silently permissive):

| Variable | Default | Purpose |
|---|---|---|
| `MEDSEAL_ENV` | `development` | `production` = refuse to start on any unsafe setting (`python -m app.hardening` lists them) |
| `MEDSEAL_DATA_KEY` | *(dev: generated file)* | base64 32-byte key for data at rest (key files, TOTP secrets); from the secret manager in production |
| `MEDSEAL_KEY_BACKEND` | `file` | `pkcs11` = keys in an HSM (`MEDSEAL_PKCS11_LIB`, `MEDSEAL_PKCS11_TOKEN`, `MEDSEAL_PKCS11_PIN`); `file` = encrypted key files (production needs `MEDSEAL_ALLOW_SOFTWARE_KEYS=1`) |
| `MEDSEAL_PROCESS_ROLE` | `all` | `api` = HTTP only, for several uvicorn workers; then run exactly one `python -m app.worker` (folder watcher, anchoring, crash-test jobs) |
| `MEDSEAL_INBOX_PREVIEW_DAYS` | `0` (keep) | days the doctor's inbox keeps image previews; the worker then removes them (verdicts stay). Required in production |
| `MEDSEAL_DB_URL` | `sqlite:///backend/medseal.db` | SQLAlchemy database URL; production: `postgresql+psycopg://user:password@host/dbname` |
| `MEDSEAL_KEYS_DIR` | `backend/keys` | device private keys (gitignored) |
| `MEDSEAL_STORAGE_DIR` | `backend/storage` | sealed files served by `GET /seal/{id}/file` |
| `MEDSEAL_CORS_ORIGINS` | `localhost:3000` variants | comma-separated allowed origins |
| `MEDSEAL_CORS_ORIGIN_REGEX` | private-LAN `:3000` pattern | LAN demo access from a phone |
| `MEDSEAL_MAX_PIXELS` | `64000000` | pixel budget checked before decoding (T10) |
| `MEDSEAL_RATE_LIMIT` | `120` | POST requests per client IP per minute (T11); `0` = off |
| `MEDSEAL_DATA_DIR` | `../data` | public/synthetic datasets for crash tests |
| `MEDSEAL_AI` | `1` | `0` disables the shield/detective inside `/verify` |
| `MEDSEAL_ADMIN_TOKEN` | *(unset)* | bearer token for `/devices`, `/revoke`, `/crash-test`, `/passport` |
| `MEDSEAL_PATIENT_SALT` | *(unset)* | HMAC salt binding DICOM PatientID without storing it (CRY-01) |
| `MEDSEAL_ROOT_KEY_PATH` / `MEDSEAL_ROOT_PUBKEY_PATH` | `backend/keys/root.{pem,pub}` | trust root (CRY-02) |
| `MEDSEAL_REQUIRE_DEVICE_CERT` | `1` | `0` = migration mode: uncertified devices warn instead of failing verification |
| `MEDSEAL_ANCHOR_PATH` | `backend/anchors/anchors.jsonl` | external, root-signed ledger anchors (CRY-03) |
| `MEDSEAL_DETECTIVE_WEIGHTS` | `backend/weights/detective.pt` | trained detective CNN weights |
| `RPC_URL` / `CONTRACT_ADDRESS` / `ANCHOR_PRIVATE_KEY` | *(unset)* | blockchain anchoring (`docs/BLOCKCHAIN.md`); unset = `blockchain: null` in `/verify` |
| `MEDSEAL_WATCH` / `MEDSEAL_WATCH_DIR` | `1` / `../data/watch` | automation: folder watcher for auto-seal / auto-verify |

Frontend (`by_billy/frontend/.env.local`, see `.env.example`):

| Variable | Purpose |
|---|---|
| `NEXT_PUBLIC_API_URL` | backend base URL the browser talks to |
| `NEXT_PUBLIC_USE_MOCK` | `1` = explicit demo-data mode; anything else requires a real backend |
| `MEDSEAL_BACKEND_URL` | server-only backend URL used by the Next.js route handlers |
| `MEDSEAL_DEVICE_TOKEN` | server-only device token, never sent to the browser |
| `MEDSEAL_ADMIN_TOKEN` | server-only admin token for the crash-test/passport route handlers |
| (no shared logins) | people sign in with personal accounts at `/login`: httpOnly + Secure + SameSite=Strict session cookie, roles decided by the backend; cross-site state-changing requests get `403` (CSRF) |

## Production deployment

`deploy/docker-compose.prod.yml` runs PostgreSQL, the API (several workers), one background worker, the
website and an nginx TLS proxy, all non-root with read-only filesystems; the database sits on an internal
network. `deploy/backup.sh` makes nightly backups. Step-by-step: **[docs/DEPLOY.md](docs/DEPLOY.md)**
(secrets, HSM, first admin, daily checks, restore, incidents).

## Tests

```bash
cd backend
.venv/bin/pytest -m "not ai" -q   # fast gate, no torch/weights/data needed
.venv/bin/pytest -q               # full suite; AI-marked tests report SKIPPED without torch/weights/data
.venv/bin/python -m scripts.demo_smoke   # end-to-end smoke test against a temporary DB/keys/storage
# the same suite on PostgreSQL (its public schema is wiped before every test — use a throwaway database):
MEDSEAL_TEST_DB_URL=postgresql+psycopg://medseal@localhost:5433/medseal_test .venv/bin/pytest -q
```

```bash
cd contracts && npx hardhat test
```

```bash
cd by_billy/frontend
npm run lint
npm run build
```

They also run on every commit (`git config core.hooksPath .githooks`) and on GitHub Actions.

## Live end-to-end check (HYG-05)

`scripts/demo_smoke.py` runs the whole pipeline in-process against a throwaway database.
`scripts/e2e_live.sh` proves the same thing over real HTTP against the two running servers, which
is what catches configuration mistakes (a stale device token, a `.env.local` pointing at the wrong
backend, a uvicorn left running against somebody else's database):

```bash
# terminal 1 - backend
cd backend && .venv/bin/uvicorn app.main:app --port 8000
# terminal 2 - frontend production build
cd by_billy/frontend && npm run build && npm run start
# terminal 3
cd backend && bash scripts/e2e_live.sh      # prints PASS/FAIL per check, exits non-zero on any FAIL
```

It signs in through the site as an admin account (`MEDSEAL_E2E_USER`, `MEDSEAL_E2E_PASSWORD`,
`MEDSEAL_E2E_TOTP_SECRET` — the base32 secret of its enrolment URI) and reads the device token from
`by_billy/frontend/.env.local`; `MEDSEAL_DEVICE_TOKEN`, `MEDSEAL_BACKEND_URL`, `MEDSEAL_FRONTEND_URL`
override. Check (e) runs a real
50-image PGD crash test, so allow it a few minutes (`MEDSEAL_E2E_CRASH_TIMEOUT`, default 1800 s).

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `/seal` uploads fail with 401 although the browser is authenticated | The device token in `.env.local` does not belong to a device in the database the backend is using. Re-mint it: `python -m scripts.create_demo_device`, then paste the printed token into `MEDSEAL_DEVICE_TOKEN`. |
| `/ledger/check` reports `anchor_mismatch` right after a fresh start | The database was reset or replaced but `backend/anchors/anchors.jsonl` was not. Anchors are append-only evidence kept outside the database, so move the stale file aside (`mv anchors/anchors.jsonl anchors/anchors.jsonl.old`) and seal again. |
| Old seals verify as `forged` / `untrusted_device` | The device predates device certificates. Run `python -m scripts.certify_devices` with `MEDSEAL_ADMIN_TOKEN` set. |
| `No images in data/nih` | `python -m scripts.fetch_dataset` has not been run. |
| `detective` is `null` in `/verify` | `weights/detective.pt` does not exist yet: run `python -m scripts.train_detective` (~20 min). Everything else (seal, verify, shield, crash test, passport) works without it. |

## Team

| Name | Role |
|---|---|
| Mirmahmudov Farrux | Backend developer |
| Normirzayev Biloliddin | Frontend developer |
| Akramov Doniyor | Designer |
| Saidazimov Emir-Said | Analyst |

## Repository

```
backend/            FastAPI: seal/, verify/, anchor/ (blockchain), ai/, passport/, automation/; tests/, scripts/
by_billy/frontend/  Next.js 16 + TypeScript + Tailwind, uz / ru / en
contracts/          MedSealAnchor smart contract (Solidity) + tests + deploy script
docs/               SPEC, ARCHITECTURE, API, BLOCKCHAIN, SECURITY, DEMO, TASKS
reference/          the original proof of concept the seal was ported from
demo.sh             one-command demo
```

Data: public datasets only (NIH ChestX-ray14, CC0; Kermany pediatric X-rays) and synthetic
forgeries. No real patient data is stored in the repository. DICOM patient tags are stripped on
upload before anything is saved.
