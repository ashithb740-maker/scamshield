

## Container deployment

The root `Dockerfile` builds the Vite frontend and packages it with FastAPI, PDF/DOCX parsing, Tesseract OCR and QR decoding libraries. The production process serves `/api/*`, the SPA routes, and `/api/health` from one origin and listens on `PORT` (default 3000). The managed container contract is set to `healthPath: /api/health`. This is configuration only; the current checkpoint has not been published. Container-local memory and files are ephemeral, so the current browser-local history is not cross-device or durable account history.
