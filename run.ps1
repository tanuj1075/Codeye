$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $Root

Write-Host "============================================================" -ForegroundColor Green
Write-Host "  CODEEYE — Obsidian Forensic Intelligence Launcher" -ForegroundColor Green
Write-Host "============================================================" -ForegroundColor Green

if (-not (Test-Path "$Root\backend\.venv\Scripts\python.exe") -or -not (Test-Path "$Root\frontend\node_modules")) {
    Write-Host "[INFO] Dependencies not yet installed. Running install.bat..." -ForegroundColor Yellow
    & "$Root\install.bat"
    if ($LASTEXITCODE -ne 0) { throw "Installation failed." }
}

$BackendExe = "$Root\backend\.venv\Scripts\python.exe"
$BackendProc = $null
$FrontendProc = $null

try {
    Write-Host "Starting FastAPI backend on http://127.0.0.1:8000 ..."
    $BackendProc = Start-Process -FilePath $BackendExe -ArgumentList "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", "8000" -WorkingDirectory "$Root\backend" -NoNewWindow -PassThru

    Write-Host "Starting Vite frontend on http://localhost:5173 ..."
    $FrontendProc = Start-Process -FilePath "npm.cmd" -ArgumentList "run", "dev", "--", "--host", "127.0.0.1", "--port", "5173" -WorkingDirectory "$Root\frontend" -NoNewWindow -PassThru

    Write-Host ""
    Write-Host "Frontend URL:  http://localhost:5173" -ForegroundColor Cyan
    Write-Host "Backend URL:   http://127.0.0.1:8000" -ForegroundColor Cyan
    Write-Host "API Docs URL:  http://127.0.0.1:8000/docs" -ForegroundColor Cyan
    Write-Host "Press Ctrl+C to shut down both services cleanly." -ForegroundColor Yellow

    while ($true) {
        if ($BackendProc.HasExited) { throw "Backend exited unexpectedly with code $($BackendProc.ExitCode)." }
        if ($FrontendProc.HasExited) { throw "Frontend exited unexpectedly with code $($FrontendProc.ExitCode)." }
        Start-Sleep -Seconds 2
    }
}
finally {
    Write-Host "`nShutting down CODEEYE child processes..." -ForegroundColor Yellow
    if ($FrontendProc -and -not $FrontendProc.HasExited) {
        Stop-Process -Id $FrontendProc.Id -Force -ErrorAction SilentlyContinue
    }
    if ($BackendProc -and -not $BackendProc.HasExited) {
        Stop-Process -Id $BackendProc.Id -Force -ErrorAction SilentlyContinue
    }
    Write-Host "[OK] Clean shutdown complete." -ForegroundColor Green
}
