import csv, json, sqlite3, xml.etree.ElementTree as ET
from pathlib import Path
from bs4 import BeautifulSoup
import fitz

SUPPORTED = {".pdf", ".txt", ".csv", ".json", ".xml", ".html", ".htm", ".sqlite", ".db"}


class EvidenceParseError(ValueError):
    pass


def _read_pdf(path: Path):
    rows = []
    with fitz.open(path) as doc:
        for page_no, page in enumerate(doc, start=1):
            text = page.get_text("text").strip()
            if text:
                rows.append({"source_ref": f"page:{page_no}", "record_type": "pdf_page", "content": text})
    return rows

def _read_text(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    return [{"source_ref": "line:1", "record_type": "text", "content": text}] if text.strip() else []

def _read_csv(path: Path):
    rows = []
    with path.open("r", encoding="utf-8-sig", errors="replace", newline="") as f:
        reader = csv.DictReader(f)
        event_key = next(
            (key for key in (reader.fieldnames or []) if key.strip().casefold() in {"event_type", "event type"}),
            None
        )
        for i, row in enumerate(reader, start=2):
            content = " | ".join(f"{k}: {v}" for k, v in row.items() if v not in (None, ""))
            if content.strip():
                rows.append({
                    "source_ref": f"row:{i}",
                    "record_type": "csv_record",
                    "event_type": (row.get(event_key) or "").strip() if event_key else "",
                    "content": content
                })
    return rows

def _read_json(path: Path):
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    items = data if isinstance(data, list) else [data]
    rows = []
    for i, item in enumerate(items, start=1):
        content = json.dumps(item, ensure_ascii=False, sort_keys=True) if isinstance(item, (dict, list)) else str(item)
        event_type = ""
        if isinstance(item, dict):
            event_type = next(
                (str(value).strip() for key, value in item.items()
                 if key.casefold() in {"event_type", "event type"} and value not in (None, "")),
                ""
            )
        rows.append({
            "source_ref": f"item:{i}",
            "record_type": "json_record",
            "event_type": event_type,
            "content": content
        })
    return rows

def _read_xml(path: Path):
    tree = ET.parse(path)
    rows = []
    for i, elem in enumerate(tree.getroot().iter(), start=1):
        if list(elem):
            continue
        value = (elem.text or "").strip()
        if value:
            rows.append({"source_ref": f"element:{i}:{elem.tag}", "record_type": "xml_element", "content": f"{elem.tag}: {value}"})
    return rows

def _read_html(path: Path):
    soup = BeautifulSoup(path.read_text(encoding="utf-8", errors="replace"), "html.parser")
    text = soup.get_text(" ", strip=True)
    return [{"source_ref": "document", "record_type": "html_document", "content": text}] if text else []

def _read_sqlite(path: Path):
    rows = []
    db = sqlite3.connect(f"file:{path.resolve()}?mode=ro", uri=True)
    try:
        tables = db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        for (table,) in tables:
            safe = table.replace('"', '""')
            cursor = db.execute(f'SELECT * FROM "{safe}" LIMIT 10000')
            cols = [d[0] for d in cursor.description or []]
            for i, values in enumerate(cursor.fetchall(), start=1):
                content = " | ".join(f"{c}: {v}" for c, v in zip(cols, values) if v is not None)
                if content:
                    rows.append({"source_ref": f"table:{table}/row:{i}", "record_type": "sqlite_record", "content": content})
    finally:
        db.close()
    return rows

def parse_file(path: Path):
    ext = path.suffix.lower()
    if ext not in SUPPORTED:
        raise EvidenceParseError(f"Unsupported file type: {ext or 'no extension'}.")
    parser = {
        ".pdf": _read_pdf, ".txt": _read_text, ".csv": _read_csv,
        ".json": _read_json, ".xml": _read_xml, ".html": _read_html,
        ".htm": _read_html, ".sqlite": _read_sqlite, ".db": _read_sqlite
    }[ext]
    try:
        return parser(path)
    except (csv.Error, json.JSONDecodeError, ET.ParseError, sqlite3.DatabaseError,
            UnicodeError, OSError, fitz.FileDataError) as exc:
        raise EvidenceParseError(
            f"Unable to extract {ext} evidence ({type(exc).__name__})."
        ) from exc
