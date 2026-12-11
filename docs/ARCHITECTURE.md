# Architecture and RAG design

## Data flow

`Investigator bearer session -> user-owned case -> source exports -> parsers -> case-scoped records -> SQLite + FTS5 -> optional MiniLM embeddings + FAISS -> hybrid retrieval -> RRF -> evidence-grounded response`

Supporting paths:
- Timeline preserves the raw timestamp and its UTC-normalized value, and exposes keyword, record type, evidence, date range, and pagination filters.
- Relationship graph extracts email, URL, phone, person, account, case reference, transaction ID, device ID, and IPv4 entities; each co-occurrence edge keeps weight and supporting record/evidence/file/source references.
- Report generator creates case-scoped PDFs with case metadata and investigator notes, corpus and timestamp statistics, a full-hash evidence inventory, entity/co-occurrence highlights, timeline samples, recent audit activity, saved findings, and scope/provenance/legal limitations.
- Local accounts store salted PBKDF2 password hashes. Registration requires at least 12 characters with uppercase, lowercase, a digit and a symbol; email syntax and reserved/disposable domains are checked, then MX/A/AAAA records are queried within a 2.5-second DNS budget. DNS timeouts/no nameservers fail open for offline use, while explicit nonexistent domains are rejected. `FORENSIQ_ALLOW_TEST_EMAILS=1` is test-only. Registration remains pending until the 6-digit, 15-minute email code is verified. SMTP delivery uses the `FORENSIQ_SMTP_*` settings; otherwise local development displays/logs the code unless `FORENSIQ_DEV_SHOW_OTP=0`. Random bearer tokens are stored by SHA-256 digest, expire after 12 hours, and are revoked on logout.
- The additive `users.is_verified` column defaults to false and becomes true after successful code verification. This demonstrates access to the mailbox, not legal identity verification.
- SQLite stores users, user-owned cases, case evidence, auth sessions, investigation history, reports and audit events. Existing single-workspace data remains assigned to the additive default case (`id=1`, `CASE-DEFAULT`); the first registered investigator claims unowned legacy cases, while subsequent accounts receive separate default cases.
- Protected API queries check case ownership before reading or mutating evidence, timelines, graphs, reports, audit entries or investigation history. Omitted `case_id` resolves to the authenticated user's first owned case; the legacy default is used only by the explicit anonymous compatibility path.
- Each investigation persists its question, answer, mode, citations and limitations under the authenticated user and selected case. Existing findings are migrated once into the history table and remain available through the legacy findings endpoint.
- Audit events include user identity where available. Login and logout events have no case ID and are visible only in that user's unfiltered audit view; case actions are scoped to owned cases.

## RAG retrieval

Keyword path: SQLite FTS5 full-text search, ordered by BM25 and filtered to the selected case. The FTS5 result is a ranked list, not a generation step.

Semantic path: `all-MiniLM-L6-v2` encodes overlapping record chunks and the question when the model and FAISS are available. Chunk metadata maps each vector back to record ID, chunk index and character span. FAISS `IndexFlatIP` retrieves nearest vectors using cosine similarity (vectors are L2-normalised); multiple chunk hits are reduced to each record's best match before fusion.

The FAISS index and chunk metadata are persisted under `data/index/faiss/`. A fingerprint covers the embedding model, chunk size/overlap, case ID, record IDs and contents. An unchanged fingerprint reuses the cache; changed records, case, model or chunk settings trigger a rebuild. Cache errors and missing semantic dependencies fall back to FTS5.

Fusion: Reciprocal Rank Fusion uses `sum(1 / (60 + rank))` over the two ranked lists. This avoids directly comparing BM25 and cosine scores, which have different scales.

Grounding: only retrieved records are passed to the optional Ollama prompt. Ollama is used only after its local service and requested model are detected; generated citations are checked against retrieved record IDs. Evidence excerpts include record ID, evidence file ID, filename, source reference, timestamp and SHA-256. Default mode shows retrieved evidence excerpts without generative completion.

Corpus-summary questions use deterministic aggregation over all records in the selected case instead of top-k retrieval. Category counts, source counts, timestamp quality and entity frequencies are computed from SQLite-backed records. Each group includes source record examples, while the response makes clear that examples are not all contributing records.

## Current implementation boundaries

- Timestamp and entity extraction are transparent rules, not a complete forensic parser or entity-resolution system. Unqualified timestamps are interpreted as UTC for normalized storage; reports and timelines retain the raw source value alongside it.
- Search results, entity links, timeline ordering and reports depend on the supported export parser and extracted data. Co-occurrence does not establish a real-world relationship, and SHA-256 comparison alone does not establish authenticity or legal chain of custody.
- The default upload cap is 100 MiB. Malformed supported files are rejected and failed imports remove any newly copied evidence file.
- Case isolation is enforced by checking ownership and filtering evidence-backed records on `case_id`. `FORENSIQ_ALLOW_ANONYMOUS=1` is a test/demo compatibility option and should not be used on shared workstations.
- Retrieval evaluation uses labelled synthetic queries and temporary database/index paths. It compares FTS5-only and hybrid modes offline; semantic-only evaluation is optional and uses cached local model weights only. Synthetic scores are not a general forensic benchmark.
