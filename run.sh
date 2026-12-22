#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

if [ ! -d "backend/.venv" ] || [ ! -d "frontend/node_modules" ]; then
  echo "[INFO] Prerequisites missing. Running install.sh..."
  bash "$ROOT_DIR/install.sh"
fi

BACKEND_PID=""
FRONTEND_PID=""

cleanup() {
  echo ""
  echo "[INFO] Stopping CODEEYE services..."
  if [ -n "$FRONTEND_PID" ] && kill -0 "$FRONTEND_PID" 2>/dev/null; then
    kill "$FRONTEND_PID" 2>/dev/null || true
  fi
  if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill "$BACKEND_PID" 2>/dev/null || true
  fi
  wait 2>/dev/null || true
  echo "[OK] Clean shutdown complete."
}

trap cleanup EXIT INT TERM

echo "============================================================"
echo "  CODEEYE — Obsidian Forensic Intelligence Launcher"
echo "============================================================"

(
  cd "$ROOT_DIR/backend"
  source .venv/bin/activate
  exec python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
) &
BACKEND_PID=$!

(
  cd "$ROOT_DIR/frontend"
  exec npm run dev -- --host 127.0.0.1 --port 5173
) &
FRONTEND_PID=$!

echo "Frontend URL:  http://localhost:5173"
echo "Backend URL:   http://127.0.0.1:8000"
echo "API Docs URL:  http://127.0.0.1:8000/docs"
echo "Press Ctrl+C to stop both services."

wait "$BACKEND_PID" "$FRONTEND_PID"
