@echo off
setlocal
echo ============================================================
echo   CODEEYE - Starting Backend and Frontend (Windows)
echo ============================================================

if not exist "backend\.venv\Scripts\python.exe" (
    echo [INFO] Virtual environment missing. Running install.bat first...
    call install.bat
    if %ERRORLEVEL% neq 0 exit /b 1
)

echo [INFO] Backend API:  http://127.0.0.1:8000
echo [INFO] Swagger Docs: http://127.0.0.1:8000/docs
echo [INFO] Frontend UI:  http://localhost:5173
echo.

start "CODEEYE Backend (FastAPI)" cmd /k "cd /d "%~dp0backend" && .venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000"
start "CODEEYE Frontend (Vite)" cmd /k "cd /d "%~dp0frontend" && npm run dev -- --host 127.0.0.1 --port 5173"

echo [OK] Both servers launched in dedicated terminal windows.
echo Close those terminal windows to stop CODEEYE cleanly.
endlocal
