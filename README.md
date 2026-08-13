# Security Assistance

AI-powered security assistance platform for vulnerability assessment, asset intelligence, risk analysis, and reporting.

## Stack

| Layer    | Technology                          |
|----------|-------------------------------------|
| Frontend | React 19, Vite, Tailwind CSS        |
| Backend  | FastAPI, Python 3.12                |
| Database | MongoDB 7                           |
| Deploy   | Docker Compose + Nginx              |

## Quick start (Docker — recommended for production)

**Prerequisites:** [Docker Desktop](https://www.docker.com/products/docker-desktop/) (or Docker Engine + Compose v2)

```bash
# 1. Configure environment
cp .env.example .env
# Edit .env — at minimum set JWT_SECRET_KEY to a long random value

# 2. Build and start all services
docker compose up --build -d

# 3. Open the app
# http://localhost
```

Default demo login (seeded on first startup):

- **Email:** `demo@security.ai`
- **Password:** `Demo1234!`

API docs: `http://localhost/api/docs` (proxied through the frontend container)

### Useful commands

```bash
docker compose ps              # service status
docker compose logs -f backend # tail backend logs
docker compose down            # stop services
docker compose down -v         # stop and remove MongoDB volume
```

## Local development (without Docker)

### Backend

```bash
cd backend
python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
cp ../.env.example .env
# Adjust MONGO_URI if MongoDB runs locally: mongodb://localhost:27017/

uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

The Vite dev server proxies `/api` requests to `http://localhost:8000`.

### MongoDB (local)

Install [MongoDB Community Server](https://www.mongodb.com/try/download/community) or run only the database container:

```bash
docker compose up mongo -d
```

If MongoDB is unavailable, the backend falls back to in-memory storage (data is not persisted).

## Environment variables

Copy `.env.example` to `.env` at the project root (Docker) or into `backend/.env` (local dev).

| Variable | Description | Default |
|----------|-------------|---------|
| `MONGO_URI` | MongoDB connection string | `mongodb://localhost:27017/` |
| `MONGO_DB_NAME` | Database name | `trustgrid_ai` |
| `JWT_SECRET_KEY` | JWT signing secret | *(must change in production)* |
| `ALLOWED_ORIGINS` | CORS origins (comma-separated) | `http://localhost:3000` |
| `NMAP_PATH` | Path to nmap binary | Windows path in config; `/usr/bin/nmap` in Docker |
| `NVD_API_KEY` | Optional NVD API key | — |
| `FRONTEND_PORT` | Host port for the web UI (Docker) | `80` |

## Production notes

1. **Change `JWT_SECRET_KEY`** — use a cryptographically random value.
2. **Set `ALLOWED_ORIGINS`** to your public domain(s).
3. **Use HTTPS** — terminate TLS at a reverse proxy (e.g. Caddy, Traefik, or a cloud load balancer) in front of the frontend container.
4. **Live network scans** — the backend container includes `nmap` with `NET_RAW` / `NET_ADMIN` capabilities. Restrict scan targets to authorized networks only.
5. **MongoDB** — the Compose file persists data in a named volume (`mongo_data`). Back up this volume for production.

## Project structure

```
├── backend/          FastAPI application
│   ├── app/          API routes, services, models
│   ├── Dockerfile
│   └── requirements.txt
├── frontend/         React SPA
│   ├── src/
│   ├── Dockerfile
│   └── nginx.conf    Production reverse proxy for /api
├── docker-compose.yml
├── .env.example
└── README.md
```

## License

Internal / hackathon project — adjust as needed for your organization.
