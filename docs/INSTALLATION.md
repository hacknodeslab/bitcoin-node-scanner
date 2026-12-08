# Installation Guide

Two toolchains, two processes: the Python backend (`src/`) and the Next.js
dashboard (`frontend/`). You can run the scanner/CLI alone without the
dashboard.

## Prerequisites

- Python ≥ 3.9 + pip
- Node.js + pnpm (only for the dashboard)
- A Shodan API key ([shodan.io](https://account.shodan.io/)) — only for
  Bitcoin scanning; not needed for Nostr recon
- Optional: MaxMind license key (GeoLite2 downloads), AbuseIPDB key
  (reputation source), NVD API key (faster NVD refresh)

## Backend

```bash
git clone https://github.com/hacknodeslab/bitcoin-node-scanner.git
cd bitcoin-node-scanner

python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install --require-hashes -r requirements.txt

cp .env.example .env            # then edit .env
```

Minimum `.env`:

```bash
SHODAN_API_KEY=...                       # required for scanning
DATABASE_URL=sqlite:///./bitcoin_scanner.db
WEB_API_KEY=<strong-random-secret>       # API auth
```

Useful optional variables (full list in `.env.example`):

| Variable | Purpose |
|----------|---------|
| `RISK_ACCESS_TOKENS` | Comma-separated tokens unlocking the gated per-IP exploitability surface |
| `MAXMIND_LICENSE_KEY` | Enables `scripts/download_geoip_dbs.sh` (GeoLite2) |
| `ABUSEIPDB_API_KEY` | Enables the AbuseIPDB reputation source |
| `NVD_API_KEY` | Higher NVD API rate limits |
| `FRONTEND_ORIGIN` | CORS allow-list (default `http://localhost:3000`) |
| `ENABLE_API_DOCS` | Expose `/docs`, `/redoc`, `/openapi.json` |

Database schema: migrations run via Alembic —

```bash
venv/bin/python -m alembic upgrade head
```

## Verify

```bash
venv/bin/python -m src.scanner --check-credits   # Shodan account/credits
venv/bin/python -m pytest tests/ -q              # test suite
```

## Dashboard (optional)

```bash
# terminal 1 — backend (after activating the venv:
# source venv/bin/activate  ·  Windows: venv\Scripts\activate)
python -m src.web.main

# terminal 2 — frontend
cd frontend
pnpm install
pnpm dev
```

`frontend/.env.local`:

```bash
NEXT_PUBLIC_API_BASE_URL=http://localhost:8000/api/v1
NEXT_PUBLIC_WEB_API_KEY=<same value as backend WEB_API_KEY>
```

Backend on `http://127.0.0.1:8000`, dashboard on `http://localhost:3000`.

## Production (timers)

The production chain runs unattended via systemd timers
(`bitcoin-scanner-ingest.timer` daily, `bitcoin-scanner-geoip.timer` weekly).
The units ship in `scripts/systemd/`, disabled by default; the runbook is in
[docs/ingestion.md](ingestion.md), and the host bootstrap + deploy flow in
[docs/deploy-frodo.md](deploy-frodo.md).

## Troubleshooting

- **"Module not found"** → activate the venv; reinstall with
  `pip install --require-hashes -r requirements.txt`.
- **"API key not found"** → set `SHODAN_API_KEY` in `.env` or the
  environment.
- **DB schema errors after pulling** → run `venv/bin/python -m alembic
  upgrade head`.
- **GeoIP download fails** → `MAXMIND_LICENSE_KEY` missing or invalid.
