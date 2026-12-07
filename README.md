# Sentinel AI

A defensive report-analysis MVP. The app does not launch scans or contact the supplied domain; it parses an existing Nmap XML or Nuclei JSONL report and sends the parsed findings to a configured AI provider for explanation and remediation.

## Requirements

- Python 3.10+
- Node.js 20+
- An OpenAI-compatible API key for AI explanations

## Start the backend

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
# Edit backend/.env and set OPENAI_API_KEY to your key.
uvicorn app.main:app --reload
```

The backend listens on `http://127.0.0.1:8000`. It loads `backend/.env` automatically; environment variables already present in the process take precedence. `backend/.env` is ignored by Git. Optionally set `OPENAI_BASE_URL` and `AI_MODEL` there for an OpenAI-compatible provider. If `OPENAI_API_KEY` is not configured, the analysis endpoint returns an explicit configuration error rather than fabricated AI output.

## Start the frontend

In another terminal from the project root:

```bash
npm install
npm run dev
```

The frontend is at `src/App.jsx`; open `http://127.0.0.1:5173/` in your browser (or the Vite URL shown in the terminal). During local development, Vite proxies `/api` requests to `http://127.0.0.1:8000`. In production, the frontend uses same-origin `/api` requests by default. To host the frontend and API on different origins, set `VITE_API_URL` at build time and configure the backend's `CORS_ORIGINS` environment variable as a comma-separated list of allowed frontend origins.

## Deploy to Vercel

The repository is configured to deploy the Vite frontend and FastAPI API together:

1. Import `onkmade/sentinel-ai` into Vercel and keep the project root set to the repository root.
2. Set `OPENAI_API_KEY` in the Vercel project's Environment Variables for the environments you deploy. Do not upload or commit `backend/.env`.
3. Deploy. Vercel builds the frontend with `npm run build`, serves the generated `dist/` frontend, and runs FastAPI as a Python Function. API endpoints remain available under `/api` on the same origin.
4. If the frontend is hosted separately, also set `CORS_ORIGINS` to its exact HTTPS origin, for example `https://sentinel-ai.example.com`.

The backend uses Vercel's Python runtime and FastAPI's frontend integration for the Vite static build. `VERCEL_URL` and `VERCEL_PROJECT_PRODUCTION_URL` are added as exact CORS origins automatically; same-origin requests do not require CORS.

## Supported reports

- Nmap XML (`-oX` output)
- Nuclei JSONL (`-jsonl` output)

Reports are limited to 1 MB and are processed in memory; the app does not persist them. The user must confirm authorization. Target labels must be syntactically valid domain names or globally routable IPs; IP literals are checked, but domain names are not DNS-resolved. No target lookups, redirects, scanning, or probing are performed.

For a UI/parser demo, click **Load synthetic demo report**, confirm authorization, then click **Preview parsed findings (no AI)**. This parses clearly labeled sample data without contacting an AI provider. **Analyze findings** uses the configured provider and requires available provider quota.

## Tests

```bash
cd backend
pytest
```
