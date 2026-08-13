#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ ! -f "$ROOT/.env" ]; then
  cp "$ROOT/.env.example" "$ROOT/.env"
  echo "Created .env from .env.example — review before production use."
fi

if [ ! -f "$ROOT/backend/.env" ]; then
  cp "$ROOT/.env.example" "$ROOT/backend/.env"
fi

echo "Starting MongoDB (Docker)..."
docker compose -f "$ROOT/docker-compose.yml" up mongo -d

echo
echo "Backend:  cd backend && source venv/bin/activate && uvicorn app.main:app --reload --port 8000"
echo "Frontend: cd frontend && npm run dev"
echo
echo "Demo login: demo@security.ai / Demo1234!"
