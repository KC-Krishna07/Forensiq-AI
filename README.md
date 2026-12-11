---
title: Forensiq Backend
emoji: 🔍
colorFrom: blue
colorTo: indigo
sdk: gradio
app_file: app.py
app_port: 7860
---

# ForensiQ AI
### An AI-Powered Digital Forensics Investigation Assistant Using Hybrid RAG and Evidence Intelligence

ForensiQ AI is a **local-first, evidence-grounded digital forensics investigation assistant**. It imports common exported evidence formats, normalises records, retrieves relevant records using a hybrid Retrieval-Augmented Generation (RAG) pipeline, and presents traceable excerpts, timelines, entity co-occurrence graphs, audit events and an evidence inventory PDF.

This is an independent academic project inspired by the publicly described SIH25198 problem area. It is not an official SIH solution or a certified forensic product.

## 1. Fixed technology stack

| Layer | Technology |
|---|---|
| Frontend | React + JavaScript (Vite) |
| Styling | Tailwind CSS |
| Charts / UI | Recharts, Lucide React |
| Relationship graph UI | React Flow |
| Backend | Python + FastAPI |
| Database | SQLite |
| Keyword retrieval | SQLite FTS5 with BM25 ranking |
| Embeddings | Sentence Transformers `all-MiniLM-L6-v2` |
| Vector retrieval | FAISS CPU |
| Hybrid fusion | Reciprocal Rank Fusion (RRF) |
| RAG response | Evidence-only extractive response by default; optional local Ollama generation |
| Graph analysis | NetworkX |
| Parsing | PyMuPDF, BeautifulSoup, Python CSV/JSON/XML/sqlite3 |
| Reports | ReportLab |
| Integrity | SHA-256 |
| Tests | pytest |

## 2. What makes this a RAG project?

The investigation assistant does not simply send a prompt to an LLM. Its core pipeline is:

1. **Ingest:** import supported evidence exports and extract text/records.
2. **Normalise:** assign record IDs, evidence IDs, source references, timestamps and extracted entities.
3. **Index:** put searchable text into SQLite FTS5 and split long records into overlapping chunks for MiniLM + FAISS. The case-aware FAISS index and chunk metadata are persisted under `data/index/faiss/` and reused when the model, chunk settings, record IDs, and contents are unchanged.
4. **Retrieve:** run keyword and semantic retrieval for an investigator's question.
5. **Fuse:** combine the two ranked result lists using Reciprocal Rank Fusion (RRF).
6. **Ground:** return excerpts from the retrieved records with evidence ID, record ID, filename, source location, timestamp and file hash.
7. **Generate (optional):** if the user explicitly enables Ollama and has a compatible local model running, ask it to formulate an answer from retrieved context. Default operation does not need an LLM.

The default evidence-only mode is intentional: the system remains useful without a paid API, cloud model or API key. Semantic embeddings are optional at runtime if the model cannot be downloaded/loaded; FTS5 keyword search still works.

## 3. Features included

- Evidence ingestion for PDF, TXT, CSV, JSON, XML, HTML and SQLite/DB exports.
- Original file copied into `data/evidence/`; SHA-256 digest recorded and re-verifiable from Evidence Manager.
- Normalised records and provenance references.
- Hybrid keyword + semantic retrieval with RRF.
- Investigation Q&A with source-linked evidence excerpts and limitations.
- Deterministic corpus summaries and event/entity aggregates, with representative record citations.
- Case-scoped evidence, findings, timeline results, graphs, audit events and report history.
- Local investigator accounts with PBKDF2 password hashes, expiring bearer sessions, and user-owned workspaces.
- Persistent, user- and case-scoped investigation history with saved answers, citations and limitations.
- Custom **Obsidian Forensic** dark and **Archival Lab** light workstation themes.
- Timestamp-based event timeline.
- Email, URL, phone, person, account, case reference, transaction ID, device ID and IPv4 entity extraction with per-record graph provenance.
- Re-verifiable SHA-256 integrity checks and extraction status reporting.
- Case investigation PDF reports with case metadata, investigator notes, corpus statistics, full SHA-256 inventory, entity/co-occurrence highlights, timeline samples, audit activity, provenance and limitations.
- Application audit log.
- 5,000+ fictional synthetic event records and small retrieval evaluation script.
- Basic backend tests.

## 4. Requirements

- Windows 10/11, macOS or Linux.
- Python 3.12 (the pinned CPU embedding stack is tested with this version).
- Node.js 20 LTS or newer and npm.
- 16 GB RAM is suitable for this CPU-oriented academic prototype; no GPU is required.
- Internet is needed to install packages and usually for the first MiniLM model download. Once packages and model weights are cached, the semantic model can run locally. No paid API or API key is required.
- Ollama is optional, not required.

## 5. Run on Windows

Open two terminals in the project root.

**Terminal 1 — backend**

```bat
run_backend.bat
```

The API will be at `http://127.0.0.1:8000`. API documentation: `http://127.0.0.1:8000/docs`.

**Terminal 2 — frontend**

```bat
run_frontend.bat
```

Open `http://127.0.0.1:5173`. The frontend launcher binds this address and fails clearly if port 5173 is already occupied instead of silently switching ports.

The backend script creates `backend\.venv` with Python 3.12 when needed, installs the pinned dependencies, and starts Uvicorn. If an existing `.venv` uses another Python version, recreate that environment with Python 3.12 before running the script. Existing database evidence is migrated additively into a default case; no evidence files or records are deleted.

On first launch, choose **Create Investigator Account**. Registration requires a 12-character password with uppercase, lowercase, numeric and symbol characters. Email syntax and reserved/disposable domains are checked; DNS MX and A/AAAA fallback checks use a 2.5-second budget and fail open only when DNS is unavailable. `FORENSIQ_ALLOW_TEST_EMAILS=1` bypasses reserved-domain and DNS checks for isolated tests only. New accounts remain pending until the 6-digit email verification code is submitted; codes expire after 15 minutes. Configure `FORENSIQ_SMTP_HOST`, `FORENSIQ_SMTP_PORT`, `FORENSIQ_SMTP_USER`, `FORENSIQ_SMTP_PASS`, and `FORENSIQ_SMTP_FROM` to deliver codes by email. Without SMTP, local development displays and logs the code unless `FORENSIQ_DEV_SHOW_OTP=0`; never use that development mode on a shared or production workstation. The first verified investigator claims the existing unowned local workspace, including the migrated default case; subsequent accounts receive separate cases. Sign-in sessions expire after 12 hours and can be revoked with **Logout**. Passwords are stored as salted PBKDF2 hashes and bearer tokens are stored as hashes in local SQLite. `users.is_verified` records completion of the code challenge; it does not guarantee legal identity. This local account system controls workspace access; it does not encrypt evidence files at rest. `FORENSIQ_ALLOW_ANONYMOUS=1` enables the legacy/demo API path for isolated tests only and should not be set on a shared workstation.

At startup, unverified accounts and their exclusively owned case data, uploaded originals, and generated reports are purged. Run `python scripts/purge_users.py` to perform the same cleanup manually. **Destructive:** `python scripts/purge_users.py --all-existing` removes all accounts (including verified ones), all cases and their data, local source files, and reports from the configured `FORENSIQ_DATA_DIR`; back up that directory first.

### Manual setup

Backend:

```bash
cd backend
py -3.12 -m venv .venv
# Windows CMD: .venv\Scripts\activate
# PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
# Windows CMD: set PYTHONPATH=.
# PowerShell: $env:PYTHONPATH="."
uvicorn forensiq.main:app --reload --host 127.0.0.1 --port 8000
```

Frontend (new terminal):

```bash
cd frontend
npm install
npm run dev
```

## 6. Try the included synthetic data

Generate the sample dataset (5,000 fictional event records):

```bash
python scripts/generate_synthetic_data.py
```

For a disposable fixture, pass an alternate output directory, for example `python scripts/generate_synthetic_data.py --output-dir %TEMP%\forensiq-sample` on Windows. The default continues to write under `data/sample/`.

Then import `data/sample/synthetic_events.csv` through **Evidence Manager**. You can ask questions such as:

- `Which records mention maya.rao@example.test?`
- `Find records that mention portal.example.test`
- `Show events involving Arjun Sen`
- `Find transaction records`

The data is fictional and uses reserved `.test` domains and documentation IP ranges.

### Investigation cases and corpus summaries

Existing single-workspace databases retain their **Default Investigation** case (`CASE-DEFAULT`) during additive migration. The first investigator account claims the unowned legacy cases; later accounts receive separate default cases and only see cases they own. Use the case selector to switch cases or **New Case** to create another. Evidence, investigation history, timeline/relationship analysis, audit entries, and reports are scoped to the logged-in user and selected case. Authenticated API calls that omit `case_id` use the account's first owned case; anonymous compatibility calls use the legacy default case.

SQLite stores cases (case number, name, description, status and timestamps), case-linked evidence/audit rows, and extracted records. Timeline rows preserve the raw timestamp alongside a UTC-normalized value when parsing succeeds. Evidence deletion removes the indexed records but intentionally retains the preserved source file.

Evidence inventory lets investigators inspect extracted source records and view or copy the complete SHA-256 digest. Generated PDFs accept optional investigator notes and include case metadata, corpus statistics, the full-hash evidence inventory, entity/co-occurrence highlights with source references, timeline samples, recent audit activity, and scope/provenance/legal limitations.

Ask **“Summarize all imported evidence”** for deterministic full-case counts: evidence files, records, extracted event categories, timestamp coverage, entities and records by source. Each category includes sample source citations; those examples are not a replacement for reviewing every contributing record. Other questions use hybrid retrieval when semantic dependencies are available, and remain usable through FTS5 keyword retrieval when they are not.

Imported files are limited to 100 MiB by default. Override this local limit with `FORENSIQ_MAX_UPLOAD_BYTES` (bytes). Duplicate files are not re-indexed within a case. Unsupported files are rejected with HTTP 415; malformed supported files are rejected with HTTP 400. Failed imports remove any newly copied evidence file and do not leave indexed records or orphaned files.

## 7. Optional local LLM (Ollama)

The project does not require Ollama. If installed, pull a small model appropriate to your machine and start the Ollama service. The default configured model is `llama3.2:1b`; change `OLLAMA_MODEL` if you use another local model. In the Investigation Assistant, tick **Use optional local Ollama generation**.

Ollama is best-effort. If it is unavailable, the application falls back to evidence-only output. The LLM must not be treated as a source of evidence; citations point to retrieved source records.

## 8. Tests and evaluation

From `backend/`:

```bash
pip install -r requirements.txt
pytest
```

The pytest suite isolates the SQLite database, evidence files, generated reports and FAISS cache under temporary paths. Semantic retrieval is disabled or stubbed in tests so the suite does not download model weights or touch the application's local evidence. Tests enable the anonymous compatibility path only within their isolated fixture.

From the project root (after generating the sample CSV if it is not present):

```bash
backend\.venv\Scripts\python.exe scripts\evaluate_retrieval.py
```

The evaluation loads the included fictional CSV into a temporary isolated database and cache, so it does not read or modify the application's evidence database, evidence directory, or FAISS cache. It compares Recall@5 and MRR@5 for FTS5-only and hybrid retrieval; semantic-only results are included when `--semantic` is requested and model weights are already cached locally. Evaluation never downloads weights. It also reports citation correctness, event classification, timeline ordering, entity precision/recall/F1 and corpus-summary count checks. These synthetic results support project evaluation; they are not a general forensic benchmark.

An alternate labelled query list can be supplied with `--queries path\to\queries.json`. It may be a JSON array or an object with a `queries` array. Each query has a `label`, `query`, and either or both of `expected_record_ids` and `expected_substrings`; an optional positive `case_id` scopes that query. A record is considered relevant if its ID is listed or its content contains any labelled substring.

```json
[
  {
    "label": "Known device record",
    "query": "DEV-01",
    "expected_substrings": ["DEV-01"],
    "case_id": 1
  }
]
```

## 9. Data layout

```text
ForensiQ-AI/
├── backend/
│   ├── forensiq/        # API, auth, parsing, ingestion, RAG, retrieval, analysis
│   ├── tests/
│   └── requirements.txt
├── frontend/
│   ├── src/
│   │   ├── pages/
│   │   └── components/
│   └── package.json
├── data/
│   ├── evidence/        # imported original copies (created at runtime)
│   ├── reports/         # generated PDF reports
│   └── sample/          # synthetic demo data
├── scripts/
├── docs/
├── run_backend.bat
└── run_frontend.bat
```

## 10. Important scope and forensic limitations

- This version supports common **exported** PDF, text, tabular, JSON, XML, HTML and SQLite evidence. It does **not** parse proprietary raw UFDR packages directly. A vendor-specific UFDR parser or a documented export step is needed for that.
- Timestamp extraction validates a set of common text formats and preserves the matched source string. Timezone-less values are assumed to be UTC when producing `timestamp_utc`; that assumption may not match the source locale. Ambiguous slash-formatted dates use month-first parsing.
- Entity extraction and event classification use transparent rules and structured export fields. They can miss values or produce false positives and are not a full named-entity recognition system.
- Graph edges mean two extracted entities co-occurred in the same record. They do not prove communication, ownership, identity or a real-world relationship.
- SHA-256 supports file-change detection but does not alone prove authenticity or legal chain of custody. Preserve original media and document acquisition/handling separately.
- Search relevance does not prove that a record is true, complete or related to wrongdoing. The system must not determine guilt, intent or legal conclusions.
- Do not upload real sensitive case material to a public repository or share it with external services. Use synthetic or authorised test material only.

## 11. API overview

- `GET /api/health`
- `POST /api/auth/register`, `POST /api/auth/login`, `GET /api/auth/me`, `POST /api/auth/logout`
- `GET /api/cases`, `POST /api/cases`, `PATCH /api/cases/{id}`
- `GET /api/cases/{id}/findings`
- `GET /api/dashboard` (optional `case_id`; omitted resolves to the caller's first owned case)
- `POST /api/evidence/upload` (optional multipart `case_id`; omitted resolves to the caller's first owned case)
- `GET /api/evidence` (optional `case_id`)
- `GET /api/evidence/{id}/records` (optional `case_id`)
- `POST /api/evidence/{id}/verify` (recomputes SHA-256 and logs the check)
- `POST /api/search`
- `POST /api/investigate`
- `GET /api/investigate/history` (optional case and limit filters; user-scoped)
- `DELETE /api/investigate/history/{history_id}` (removes only the caller's saved entry)
- `GET /api/timeline` (optional case, date, event type, evidence, pagination filters)
- `GET /api/graph` (optional case and entity-type filter; edges include supporting record provenance)
- `GET /api/audit` (optional case/action filter)
- `GET /api/reports` (case-scoped generated report history)
- `POST /api/reports/generate` (optional `case_id` query parameter and JSON `notes`)
- `GET /api/reports/download/{filename}`
- `DELETE /api/evidence/{id}` (removes database index entries; retained original file is not deleted)

Protected workspace endpoints require `Authorization: Bearer <token>` unless the test/demo-only anonymous flag is enabled. Search and investigate accept an optional `case_id` in the JSON body. Timeline, graph, dashboard, audit, report, and history endpoints accept it as a query parameter; omission selects the caller's first owned case, or the legacy default case in anonymous mode. `FORENSIQ_CHUNK_SIZE` and `FORENSIQ_CHUNK_OVERLAP` tune semantic chunking; the embedding model and case/record fingerprint are included in cache validation.

## 12. Next engineering milestones

1. Add robust per-format timestamp schemas and timezone normalisation.
2. Persist/rebuild the FAISS index to avoid recomputing embeddings after each backend restart.
3. Add configurable chunking for long PDFs and documents.
4. Add case-level access controls and immutable audit export for multi-user deployments.
5. Improve structured entity and timezone extraction with validated source-format schemas.
6. Build a larger expert-labelled evaluation set and compare keyword-only, vector-only and hybrid retrieval.
7. Add vendor-approved UFDR export/parser integration if access and format documentation are available.
