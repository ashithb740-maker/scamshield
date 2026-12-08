# ScamShield AI

**Detect Before You Trust.**

ScamShield AI is a multi-format digital-safety scanner for suspicious links, messages, emails, QR codes, images, and documents.

## Scanning workflow

- **Link:** inspect URL structure without opening or fetching the destination.
- **Message and email:** analyse text with transparent rules and optional server-side AI classification.
- **Image and QR:** validate the uploaded image, extract visible text with OCR where available, and decode QR content where the optional QR library is available. QR destinations are analysed as text and are never opened.
- **Documents:** extract text from PDF, DOCX, EML, TXT, MD, CSV, and JSON files, then scan the extracted content.
- **Reports:** show risk indicators, matched evidence, a recommended next step, and limitations.

Uploaded originals are processed in memory and are not persisted by the API. Scan text is sent to the server; do not submit passwords, OTPs, payment credentials, or other highly sensitive information.

## Run locally

### Frontend and API

The repository uses a Vite frontend and FastAPI backend. For the integrated container, build and run with Docker:

```bash
docker build -t scamshield .
docker run --rm -p 3000:3000 scamshield
```

Open http://localhost:3000. API health is available at `/api/health`.

For local development, install the root dependencies with pnpm, install Python packages from `backend/requirements.txt`, run the API on port 8000, and run Vite using the root scripts. Vite proxies `/api` requests to `http://127.0.0.1:8000`.

## Optional AI configuration

The API always has transparent heuristic checks. To enable optional AI-assisted message/email and extracted-file classification, set these variables in the backend runtime:

- `MANUS_API_URL`: OpenAI-compatible API base URL
- `MANUS_API_KEY`: server-side API key
- `SCAMSHIELD_AI_MODEL`: optional model name (defaults to `gpt-5-nano`)

Keep these values on the server only. Never add the API key to a `VITE_*` variable or commit a real key. If the model service is not configured or is unavailable, the API labels the result as a heuristic fallback. A heuristic score or AI classification is not a guarantee of safety and is not a probability of fraud.

## Supported upload limits

- Maximum upload size: 10 MiB
- PDF: up to 100 pages
- Image: up to 25 megapixels
- OCR and QR decoding depend on the system packages installed in the runtime. If extraction fails, the report says that no readable text was available rather than treating the file as safe.

## Important limitations

- ScamShield does not visit links, expand URL shorteners, or query an external domain-reputation feed.
- Heuristic indicators are triage signals, not validated probabilities.
- AI assistance is optional and can be unavailable; the fallback is explicitly labelled.
- A low score does not mean that content is safe.
- Account authentication and durable cross-device scan history are not configured in this demo.

## Deployment

The root Dockerfile builds the Vite app and packages the static build with FastAPI. The FastAPI process serves both `/api/*` and the built single-page application from one origin on the platform-provided `PORT`.
