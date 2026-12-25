# Source with the private rehearsal directory as the sole argument, from the repository root.
demo_state=$(cd "${1:?Missing rehearsal directory}" && pwd -P) || return 1
[[ -f "$demo_state/.medseal-demo" ]] || { echo "Not a rehearsal directory" >&2; return 1; }
export MEDSEAL_TEST_DB_URL="" MEDSEAL_PORT=8000 MEDSEAL_BEHIND_PROXY=0
export MEDSEAL_DB_URL="sqlite:///$demo_state/rehearsal.db"
export MEDSEAL_KEYS_DIR="$demo_state/keys" MEDSEAL_STORAGE_DIR="$demo_state/storage"
export MEDSEAL_ROOT_KEY_PATH="$demo_state/keys/root.pem" MEDSEAL_ROOT_PUBKEY_PATH="$demo_state/keys/root.pub"
export MEDSEAL_ANCHOR_PATH="$demo_state/anchors/ledger.jsonl" MEDSEAL_WATCH_DIR="$demo_state/watch"
export MEDSEAL_ENV=development MEDSEAL_WATCH=0 MEDSEAL_WARMUP=1 MEDSEAL_PROCESS_ROLE=all
export MEDSEAL_AI=1 MEDSEAL_ANCHOR=1 MEDSEAL_ANCHOR_INTERVAL=3 MEDSEAL_ANCHOR_CONFIRMATIONS=1
export MEDSEAL_KEY_BACKEND=file MEDSEAL_DATA_KEY='' MEDSEAL_ANCHOR_KEY_LABEL=''
# Written once by demo.sh: every terminal of one rehearsal must use the same salt.
MEDSEAL_PATIENT_SALT=$(cat "$demo_state/patient_salt" 2>/dev/null || true); export MEDSEAL_PATIENT_SALT
export MEDSEAL_DOCTOR_TOKEN='' MEDSEAL_ADMIN_TOKEN='' MEDSEAL_WATCH_HOSPITALS='{}'
export MEDSEAL_GATEWAY_HOSPITAL='Demo' MEDSEAL_TRUSTED_PROXIES=''
export RPC_URL=http://127.0.0.1:8545 CHAIN_ID=31337 EXPLORER_URL='' ANCHOR_PRIVATE_KEY=''
export MEDSEAL_BACKEND_URL="http://127.0.0.1:${MEDSEAL_PORT:-8000}/api" MEDSEAL_FRONTEND_URL=http://127.0.0.1:3000
export MEDSEAL_COOKIE_SECURE=0 NEXT_TELEMETRY_DISABLED=1 HARDHAT_DISABLE_TELEMETRY_PROMPT=true npm_config_offline=true
export MEDSEAL_DATA_DIR="$(pwd)/data" MEDSEAL_DETECTIVE_WEIGHTS="$(pwd)/backend/weights/detective.pt"
export PYTHON_DOTENV_DISABLED=1
