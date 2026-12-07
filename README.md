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
# First-time setup only: cp .env.example .env
# Set OPENAI_API_KEY in .env; don't overwrite an existing .env.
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

To run the multi-service Vercel routing locally instead, install the Vercel CLI (`npm install --global vercel`) and run `vercel dev` from the repository root.

## Deploy to Vercel as multiple services

The root `vercel.json` defines two independently deployed services in one Vercel project:

- `app` builds the Vite frontend from the repository root and receives public non-API paths.
- `backend` runs FastAPI from `backend/` and receives public `/api/*` paths.

To deploy:

1. Import `onkmade/sentinel-ai` into Vercel and keep the project root at the repository root.
2. Set `OPENAI_API_KEY` in the Vercel project environment variables. Do not upload or commit `backend/.env`.
3. Deploy the project. The frontend calls the API through same-origin `/api` URLs.

Both services are public on their assigned paths; requests under `/api/*` are routed to FastAPI, and other paths go to the frontend. The browser calls the API through the public rewrite, so there is no server-side service-to-service call and no service binding is configured. If server-side code later calls the backend directly, add a binding to the calling service and use its injected URL at runtime.

The Python service has no frontend files and can be deployed independently from the Vite service. When developing the multi-service project locally with Vercel, use `vercel dev` from the repository root.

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
