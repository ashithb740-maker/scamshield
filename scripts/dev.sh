#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
uvicorn backend.app.main:app --host 0.0.0.0 --port 8000 &
api_pid=$!
cleanup(){ kill "$api_pid" 2>/dev/null || true; }
trap cleanup EXIT INT TERM
pnpm dev
