#!/usr/bin/env bash
# One-time setup: venv, packages, and a .env holding a strong random SECRET_KEY.
set -euo pipefail
cd "$(dirname "$0")/.."
[ -d .venv ] || python3 -m venv .venv
.venv/bin/pip install -q -r requirements.txt
if [ ! -f .env ]; then
  umask 077
  echo "SECRET_KEY=$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')" > .env
  echo "Wrote .env with a new random SECRET_KEY."
fi
