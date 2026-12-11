# Demo and evaluation plan

## Demo sequence

1. Start backend and frontend; create an investigator account with a deliverable email domain and a 12+ character mixed-case password containing a digit and symbol, or sign in. Email DNS checks are bounded and tolerate offline resolvers.
2. Switch between **Obsidian Forensic** and **Archival Lab** using the header theme toggle.
3. Generate sample data using `python scripts/generate_synthetic_data.py`.
4. Import `data/sample/synthetic_events.csv` into the selected user-owned case.
5. Ask `Summarize all imported evidence` and verify full-corpus counts and sample citations.
6. Ask a record-level question; inspect its citations, then reload it from **Saved Investigation History** and delete an old entry.
7. Open Timeline Explorer and Relationship Explorer to inspect filters and supporting source provenance.
8. In Evidence Manager, inspect source records, view/copy the full SHA-256 digest, and recalculate it.
9. Add investigator notes, generate the case PDF, and review its evidence inventory, timeline, audit activity and limitations.
10. Sign out and sign back in to verify the investigator identity, cases and saved history persist.

## Evaluation metrics to report

- Recall@5: relevant labelled evidence records present in top five / total relevant records.
- MRR@5: reciprocal rank of the first relevant record, averaged over queries.
- Citation correctness: proportion of answer citations that point to records supporting the cited claim.
- Faithfulness: human review that each factual answer statement is supported by cited evidence.
- Timeline correctness: compare extracted and ordered event timestamps against known synthetic ground truth.
- Ablation: compare FTS5-only, FAISS-only and hybrid RRF retrieval.

Run `backend\.venv\Scripts\python.exe scripts\evaluate_retrieval.py` from the project root. The evaluator loads the synthetic CSV into a temporary isolated database, evidence directory, and FAISS cache. It reports mean Recall@5 and MRR@5 separately for FTS5-only, semantic-only, and hybrid RRF retrieval. By default, semantic retrieval is not loaded, so evaluation runs offline; `--semantic` enables semantic-only and semantic/hybrid comparison using cached local weights and never downloads a model.

The default query set includes labelled transactions, case references, email addresses, and URLs. For custom labels, use `--queries path\to\queries.json` with either a JSON array or `{"queries": [...]}`. Each entry contains `label` and `query`, plus `expected_record_ids`, `expected_substrings`, or both. `case_id` is optional and defaults to case 1. A record is relevant when its ID is listed or its content contains any expected substring.

The evaluator imports a separate synthetic corpus copy into each requested case in its temporary database. Since record IDs are allocated during those imports, expected substrings are the most portable labels across cases.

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

Additional checks report citation correctness, event classification, UTC timeline ordering, expanded-entity precision/recall/F1, and corpus-summary counts. These synthetic results are for project evaluation only; they are not a general forensic benchmark.
