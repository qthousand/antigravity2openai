#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

PORT="${PORT:-18331}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --port|-p)
      PORT="${2:?Missing value for --port}"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done
export PORT

if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required (Python 3.10+)." >&2
  exit 1
fi

if [[ ! -x ".venv/bin/python" ]]; then
  echo "[1/3] Creating virtual environment in .venv ..."
  python3 -m venv .venv
fi

echo "[2/3] Installing / verifying dependencies..."
.venv/bin/python -m pip install --disable-pip-version-check -q -r requirements.txt

echo "[3/3] Starting Antigravity2OpenAI Gateway on http://127.0.0.1:${PORT} ..."
exec .venv/bin/python bridge.py
