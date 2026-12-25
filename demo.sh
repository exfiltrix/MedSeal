#!/usr/bin/env bash
# Start a fresh offline rehearsal. No shared database, backend/.env or remote blockchain.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
root=$(pwd -P)
web="$root/by_billy/frontend"
hardhat="$root/contracts/node_modules/.bin/hardhat"
[[ -x "$hardhat" && -x backend/.venv/bin/uvicorn && -x "$web/node_modules/.bin/next" &&
   -f "$web/.next/standalone/server.js" && -s contracts/artifacts/contracts/MedSealAnchor.sol/MedSealAnchor.json ]] ||
  { echo "FAIL prepare local tools, contract and website first (docs/DEMO.md)"; exit 1; }
state=$(mktemp -d "${TMPDIR:-/tmp}/medseal-stage.XXXXXXXX")
touch "$state/.medseal-demo"
head -c 32 /dev/urandom | base64 > "$state/patient_salt"
source scripts/demo_env.sh "$state"
echo "Rehearsal directory $demo_state"
echo "Private credentials in accounts.json. Do not project this file."
(cd backend && .venv/bin/python -m scripts.preflight --before-start)
(cd backend && .venv/bin/python -m scripts.rehearsal)

children=()
cleanup() {
  for pid in "${children[@]}"; do kill "$pid" 2>/dev/null || true; done
  wait || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# Hardhat prints test account secrets on boot. Discard that output completely.
(cd contracts && exec "$hardhat" node --hostname 127.0.0.1 > /dev/null 2>&1) &
children+=("$!")
for _ in {1..50}; do
  if curl --noproxy '*' -fsS -m 1 -H "Content-Type: application/json" \
    -d '{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}' "$RPC_URL" 2>/dev/null |
    grep -q '"0x7a69"'; then break; fi
  sleep .2
done
kill -0 "${children[0]}" || { echo "FAIL local chain"; exit 1; }
address=$(cd contracts && "$hardhat" run --no-compile scripts/deploy.js --network localhost |
          sed -n 's/^CONTRACT_ADDRESS=//p')
[[ $address =~ ^0x[0-9a-fA-F]{40}$ ]] || { echo "FAIL deployment"; exit 1; }
echo "$address" > "$demo_state/contract"
export CONTRACT_ADDRESS="$address"
mkdir -p "$web/.next/standalone/.next/static"
cp -R "$web/.next/static/." "$web/.next/standalone/.next/static/"
(cd "$web/.next/standalone" && HOSTNAME=127.0.0.1 PORT=3000 exec node server.js > "$demo_state/web.log" 2>&1) &
children+=("$!")
(
  # Public local development account, derived only inside the loopback backend process.
  ANCHOR_PRIVATE_KEY=$(cd contracts && node -e 'process.stdout.write(require("ethers").Wallet.fromPhrase(
    "test test test test test test test test test test test junk").privateKey)')
  export ANCHOR_PRIVATE_KEY
  cd backend
  exec .venv/bin/uvicorn app.main:app --no-proxy-headers --no-access-log --host 127.0.0.1 \
    --port "${MEDSEAL_PORT:-8000}" > "$demo_state/api.log" 2>&1
) &
children+=("$!")
echo "Website $MEDSEAL_FRONTEND_URL"
echo "Run scripts/preflight.sh \"$demo_state\" before presenting. Stop with Ctrl+C."
while true; do
  for pid in "${children[@]}"; do
    kill -0 "$pid" 2>/dev/null || { echo "FAIL demo service exited, check logs in $demo_state"; exit 1; }
  done
  sleep 1
done
