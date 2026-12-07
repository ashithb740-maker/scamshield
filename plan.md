# ScamShield AI — implementation and design plan

## Product and architecture

Deliver an accessible responsive cybersecurity SaaS front end with six practical scanners, transparent heuristic risk reports, safety education, account entry points, dashboard/history, and downloadable report output. Use React, TypeScript, Vite, Tailwind CSS and Recharts on the client; FastAPI for the API; Supabase PostgreSQL/Auth as the intended hosted identity and persistence provider. A sample project exists in the connected Supabase account but its ownership/authorization is not established by this build request, so do not mutate it or point the app at it. The UI/API must run without fabricated results and clearly indicate when hosted Supabase configuration is absent. Keep detection logic explicit and deterministic; no model/dataset or accuracy claims.

URL scans parse and validate without fetching or opening the submitted destination. Email, message and extracted text scans identify URLs and transparent indicators. Image/QR/document workflows validate file types and sizes; QR decode and OCR are capability-gated according to installed dependencies, with no unsafe auto-navigation. PDFs receive safe text extraction. Reports expose 0–100 risk score, configured risk band, heuristic confidence distinct from correctness, named evidence, advice, and timestamps. Persist only metadata and extracted indicators when authenticated storage is configured; avoid retaining originals. Never fabricate activity or backend-derived stats.

## Design

Confirmed design: clean white SaaS interface with navy text, blue accents, soft gray surfaces, fine borders, responsive accessible controls. The chosen movement is editorial cybersecurity instrumentation: calm and evidence-first, not alarmist. Principles: (1) every risk claim links to a visible indicator, (2) protect privacy by default, (3) clear hierarchy from verdict to evidence to next action, and (4) readable on mobile and keyboard. Palette: midnight navy for dependable structure, vivid blue for action, pale slate for secondary surfaces, restrained amber/red only for severity. Layout: offset editorial hero and side-by-side product proof, then a practical scanner workbench and compact dashboard; avoid generic centered card grids. Signature motifs: shield/checksum mark; numbered evidence rails; thin blue scan-line accents. Interaction: explicit submit, visible file limits, validation before analysis, progress states, reversible navigation, and an always-visible caution that low risk is not proof of safety. Motion is brief and non-essential; honor reduced-motion. Typography: modern system sans (Inter-like) with compact monospace only for URLs, scores and technical evidence; clear semantic type scale. Brand essence: practical evidence-first scam screening for everyday internet users; calm, precise, protective. Brand voice: direct, explanatory and non-alarmist. Examples: “Check the evidence before you click.” “A low score is not a guarantee.” Wordmark: custom shield outline with a split scan aperture and a small verification spark, paired with ScamShield AI. Signature brand blue: clear, high-contrast cobalt.

## Project structure

- `frontend/`: React/TypeScript/Vite UI, route shells, scanner forms, results, dashboard, safety pages and report export.
- `backend/app/`: FastAPI app, deterministic detector modules, bounded upload parsing, models and API endpoints.
- `backend/tests/`: detector and endpoint checks that do not seed or write to the shared hosted production database.
- `public/manus-routes.json`: canonical source route manifest.
- root `README.md`, `TODO.md`, `plan.md`, runtime command/config and environment example: setup, safe local use, and unconfigured hosted integrations.

## Constraints

No Supabase URL/anon key/project authorization has been supplied for this application, and the existing connected projects are unrelated by name; no external Supabase project/schema will be altered. Therefore real Supabase Auth, multi-user persistent history, and production deployment configuration must remain clearly unconfigured until the owner supplies/configures a dedicated project and credentials. Implement the usable client/API and safe heuristic scans; do not represent local/demo state as hosted persistence. Do not claim ML training, accuracy, deepfake detection or real-world threat intelligence. Backend parsers must limit type and size, store randomized temporary files only, and never execute or navigate submitted content.
