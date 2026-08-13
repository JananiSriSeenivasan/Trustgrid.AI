$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot

if (-not (Test-Path "$Root\.env")) {
    Copy-Item "$Root\.env.example" "$Root\.env"
    Write-Host "Created .env from .env.example — review before production use."
}

if (-not (Test-Path "$Root\backend\.env")) {
    Copy-Item "$Root\.env.example" "$Root\backend\.env"
}

Write-Host "Starting MongoDB (Docker)..."
docker compose -f "$Root\docker-compose.yml" up mongo -d

Write-Host ""
Write-Host "Backend:  cd backend; .\venv\Scripts\Activate.ps1; uvicorn app.main:app --reload --port 8000"
Write-Host "Frontend: cd frontend; npm run dev"
Write-Host ""
Write-Host "Demo login: demo@security.ai / Demo1234!"
