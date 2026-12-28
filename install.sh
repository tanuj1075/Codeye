#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT_DIR"

echo "============================================================"
echo "  CODEEYE — Obsidian Forensic Intelligence Installer (Unix)"
echo "============================================================"
echo "[INFO] Detected OS: $(uname -s) ($(uname -m))"

PYTHON_BIN=""
if command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
elif command -v python >/dev/null 2>&1; then
  PYTHON_BIN="python"
else
  echo "[ERROR] Python 3.11+ is required." >&2
  exit 1
fi

command -v node >/dev/null 2>&1 || { echo "[ERROR] Node.js is required." >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "[ERROR] npm is required." >&2; exit 1; }

$PYTHON_BIN --version
node --version
npm --version

if [ ! -f ".env" ]; then
  cp ".env.example" ".env"
  echo "[OK] Created .env from .env.example"
fi

mkdir -p storage/uploads storage/reports storage/evidence

echo "[1/3] Creating Python virtual environment and installing backend packages..."
cd "$ROOT_DIR/backend"
if [ ! -d ".venv" ]; then
  $PYTHON_BIN -m venv .venv
fi
source .venv/bin/activate
pip install --upgrade pip -q
pip install -r requirements.txt

echo "[2/3] Initializing SQLite database and seeding demo data..."
python -c "from app.database.session import init_db, SessionLocal; from app.database.seed import seed_database; init_db(); db = SessionLocal(); seed_database(db); db.close(); print('[OK] Database initialized and seeded.')"

echo "[3/3] Installing frontend packages..."
cd "$ROOT_DIR/frontend"
npm install

echo ""
echo "[SUCCESS] CODEEYE installation completed!"
echo "Run ./run.sh to start CODEEYE."
echo "Demo Admin: admin@codeeye.local / CodeEye@123"
