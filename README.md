# ScamShield AI

“Detect Before You Trust.” An evidence-first scanner UI/API. Detection is transparent heuristics, not a trained model, reputation lookup, or guarantee of safety.

## Current implementation

- Vite + React + TypeScript front end at port 3000.
- FastAPI API at port 8000; Vite proxies `/api` to it.
- URL, email, message, image, QR, and document submission endpoints. URL analysis never fetches or opens a destination. Image QR/OCR capabilities are best-effort and report unavailable parser capabilities honestly.
- Risk scores are heuristic signals, not calibrated probabilities; confidence is labelled separately.
- Local demo history is browser-local and must not be treated as shared, protected server history.

## Run locally

1. Python 3.11+ and Node.js 20+ required.
2. `python3 -m venv .venv && . .venv/bin/activate && pip install -r backend/requirements.txt`
3. `pnpm install`
4. Start API: `uvicorn backend.app.main:app --host 0.0.0.0 --port 8000`
5. Start UI: `pnpm dev --host 0.0.0.0 --port 3000`

The managed preview command starts both via `scripts/dev.sh`. Scanner API docs are available at `/api/docs` while running.

## Supabase setup (not configured)

Create a dedicated Supabase project for ScamShield AI, enable Supabase Auth email/password, configure redirect URLs and password reset URLs for the deployed origin, then set `VITE_SUPABASE_URL`, `VITE_SUPABASE_ANON_KEY`, and server-side `SUPABASE_URL`/`SUPABASE_SERVICE_ROLE_KEY` only in protected deployment secrets. Never expose the service-role key in the browser. Apply `supabase/schema.sql` in that dedicated project and verify RLS. This repository does not connect to or change the account's existing unrelated Supabase projects. Until configured, login/account links explain this prerequisite, and dashboard shows only actual local browser activity.

## Safety limits

Supported uploads are limited to 10 MiB and MIME/extension allowlists. Files are processed from temporary randomized paths and removed after analysis. No user-controlled URL is requested by the server. The heuristics are educational indicators only; low risk is not proof of safety.

## Deployment

Deploy the frontend and Python API with Vite's `/api` proxy replaced by an origin-relative reverse proxy, or deploy them behind a single origin. Set API and Supabase secrets server-side, configure TLS and CORS/cookies for the intended origin, and never publish with placeholder provider values. API rate limiting is in-memory and only suitable for a single-process demo; use a shared limiter before multi-instance production. Add real OCR/QR system packages and run security/parser tests before enabling those capabilities in a production release.
