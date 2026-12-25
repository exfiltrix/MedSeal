#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/demo_env.sh "${1:?Use scripts/preflight.sh <rehearsal directory printed by demo.sh>}"
cd backend
exec .venv/bin/python -m scripts.preflight
