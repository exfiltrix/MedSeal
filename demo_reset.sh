#!/usr/bin/env bash
# Put the demo database back to its saved clean state, e.g. after a step 3b rehearsal.
#   ./demo_reset.sh --save    remember the current state as the clean one
#   ./demo_reset.sh           go back to it (what is there now is kept in data/demo_before_reset)
# Stop ./demo.sh first. Local SQLite demo only.
set -euo pipefail
root=$(cd "$(dirname "$0")" && pwd)
saved="$root/data/demo_backup"
if lsof -iTCP:"${MEDSEAL_PORT:-8000}" -sTCP:LISTEN >/dev/null 2>&1; then
  echo "the backend is running: stop ./demo.sh first (Ctrl+C)"; exit 1
fi
if grep -q '^MEDSEAL_DB_URL=' "$root/backend/.env" 2>/dev/null; then
  echo "backend/.env uses another database: this script only handles backend/medseal.db"; exit 1
fi
snapshot() {  # <target directory>
  mkdir -p "$1/storage"
  sqlite3 "$root/backend/medseal.db" ".backup '$1/medseal.db'"
  cp -p "$root/backend/anchors/anchors.jsonl" "$1/anchors.jsonl"
  cp -Rp "$root/backend/storage/." "$1/storage/"
}
if [ "${1:-}" = "--save" ]; then snapshot "$saved"; echo "saved to data/demo_backup"; exit 0; fi
[ -f "$saved/medseal.db" ] && [ -f "$saved/anchors.jsonl" ] || { echo "nothing saved yet: ./demo_reset.sh --save"; exit 1; }
snapshot "$root/data/demo_before_reset"
rm -f "$root/backend/medseal.db-wal" "$root/backend/medseal.db-shm"
cp -p "$saved/medseal.db" "$root/backend/medseal.db"
cp -p "$saved/anchors.jsonl" "$root/backend/anchors/anchors.jsonl"
cp -Rp "$saved/storage/." "$root/backend/storage/"
echo "restored; start again with ./demo.sh"
