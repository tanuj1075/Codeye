# Installation Guide (Windows, macOS, Linux & Docker)

## Prerequisites
- **Python**: 3.11+
- **Node.js & npm**: Node.js 18+ / npm 9+
- **Database**: SQLite (zero external setup) or optional PostgreSQL 15+ via `DATABASE_URL`.

## 1. Windows 10 / 11
```bat
cd CODEEYE
install.bat
run.bat
```
Or with PowerShell:
```powershell
cd CODEEYE
.\run.ps1
```

## 2. macOS & Ubuntu Linux
```bash
cd CODEEYE
chmod +x install.sh run.sh
./install.sh
./run.sh
```

## 3. Optional PostgreSQL Configuration
Copy `.env.example` to `.env` and set:
```env
DATABASE_URL=postgresql+psycopg://codeeye:changeme@localhost:5432/codeeye
```
Then run Alembic migrations inside `backend/`:
```bash
alembic upgrade head
```

## 4. Optional Docker Compose
```bash
cd CODEEYE
docker compose up --build
```
