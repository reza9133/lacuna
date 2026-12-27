#!/usr/bin/env bash
# One command for Codespaces or any Linux/macOS shell with Python 3.12+.
#
#   bash scripts/run_live_e2e.sh                     # deploy a fresh contract and run
#   bash scripts/run_live_e2e.sh --address 0xABC...  # run against your deployment
set -euo pipefail
cd "$(dirname "$0")/.."

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi
# shellcheck disable=SC1091
source .venv/bin/activate
python -m pip install -q --upgrade pip
python -m pip install -q -r requirements.txt

if [ "${SKIP_PREFLIGHT:-0}" != "1" ]; then
  python scripts/preflight.py
fi

if [ "$#" -eq 0 ]; then
  set -- --deploy
fi
python scripts/live_e2e.py "$@"
