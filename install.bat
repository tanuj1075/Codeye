@echo off
setlocal enabledelayedexpansion
echo ============================================================
echo   CODEEYE - Obsidian Forensic Intelligence Installer (Win)
echo ============================================================

where python >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Python 3.11+ not found in PATH.
    exit /b 1
)
where node >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] Node.js not found in PATH.
    exit /b 1
)
where npm >nul 2>nul
if %ERRORLEVEL% neq 0 (
    echo [ERROR] npm not found in PATH.
    exit /b 1
)

python --version
node --version
npm --version

if not exist ".env" (
    copy ".env.example" ".env" >nul
    echo [OK] Created .env from .env.example
)

if not exist "storage\uploads" mkdir "storage\uploads"
if not exist "storage\reports" mkdir "storage\reports"
if not exist "storage\evidence" mkdir "storage\evidence"

echo [1/3] Setting up Python virtual environment and backend dependencies...
cd backend
if not exist ".venv" (
    python -m venv .venv
    if %ERRORLEVEL% neq 0 exit /b 1
)
call .venv\Scripts\activate.bat
python -m pip install --upgrade pip -q
pip install -r requirements.txt
if %ERRORLEVEL% neq 0 exit /b 1

echo [2/3] Initializing database and seeding administrator and demo records...
python -c "from app.database.session import init_db, SessionLocal; from app.database.seed import seed_database; init_db(); db = SessionLocal(); seed_database(db); db.close(); print('[OK] Database initialized and seeded.')"
if %ERRORLEVEL% neq 0 exit /b 1
cd ..

echo [3/3] Installing frontend dependencies...
cd frontend
call npm install
if %ERRORLEVEL% neq 0 exit /b 1
cd ..

echo.
echo [SUCCESS] CODEEYE installation completed!
echo Run run.bat or run.ps1 to start CODEEYE.
echo Demo Admin: admin@codeeye.local / CodeEye@123
endlocal
