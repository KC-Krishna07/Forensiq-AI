import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.pdfgen.canvas import Canvas
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from .analysis import get_corpus_summary, get_graph
from .config import REPORT_DIR
from .db import audit, connection


def _safe_paragraph(value, style):
    return Paragraph(escape(str(value or "")).replace("\n", "<br/>"), style)


def _digest_paragraph(value, style):
    digest = str(value or "")
    wrapped = "<br/>".join(
        escape(digest[index:index + 16]) for index in range(0, len(digest), 16)
    )
    return Paragraph(wrapped or "Unavailable", style)


def _draw_page_number(canvas: Canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(colors.HexColor("#cbd5e1"))
    canvas.line(15 * mm, 13 * mm, 195 * mm, 13 * mm)
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.HexColor("#475569"))
    canvas.drawString(15 * mm, 8 * mm, "ForensiQ AI — investigative aid; verify findings against preserved originals.")
    canvas.drawRightString(195 * mm, 8 * mm, f"Page {doc.page}")
    canvas.restoreState()


def create_report(case_id: int | None = None, investigator_notes: str = ""):
    case_id = 1 if case_id is None else case_id
    generated_at = datetime.now(timezone.utc)
    filename = f"forensiq_case_{case_id}_{generated_at.strftime('%Y%m%d_%H%M%S_%f')}.pdf"
    path = REPORT_DIR / filename
    with connection() as conn:
        case = conn.execute(
            "SELECT id, case_number, name, description, status, created_at "
            "FROM cases WHERE id=?",
            (case_id,)
        ).fetchone()
        if not case:
            raise ValueError("Case not found.")
        files = conn.execute(
            "SELECT e.id, e.filename, e.sha256, e.file_type, e.size_bytes, e.imported_at, "
            "e.extraction_status, e.extraction_error, COUNT(r.id) AS record_count "
            "FROM evidence_files e LEFT JOIN records r ON r.evidence_file_id=e.id "
            "WHERE e.case_id=? GROUP BY e.id ORDER BY e.id",
            (case_id,)
        ).fetchall()
        findings = conn.execute(
            "SELECT id, question, answer, mode, citations_json, created_at "
            "FROM investigation_findings WHERE case_id=? ORDER BY id DESC LIMIT 25",
            (case_id,)
        ).fetchall()
        recent_audit = conn.execute(
            "SELECT action, details, created_at FROM audit_log "
            "WHERE case_id=? ORDER BY id DESC LIMIT 15",
            (case_id,)
        ).fetchall()
        timeline_events = conn.execute(
            "SELECT r.id AS record_id, r.timestamp, r.timestamp_utc, r.source_ref, "
            "r.event_type, e.filename FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? AND r.timestamp_status='valid' AND r.timestamp IS NOT NULL "
            "ORDER BY COALESCE(r.timestamp_utc, r.timestamp), r.id LIMIT 8",
            (case_id,)
        ).fetchall()
        latest_event = conn.execute(
            "SELECT r.id AS record_id, r.timestamp, r.timestamp_utc, r.source_ref, "
            "r.event_type, e.filename FROM records r "
            "JOIN evidence_files e ON e.id=r.evidence_file_id "
            "WHERE e.case_id=? AND r.timestamp_status='valid' AND r.timestamp IS NOT NULL "
            "ORDER BY COALESCE(r.timestamp_utc, r.timestamp) DESC, r.id DESC LIMIT 1",
            (case_id,)
        ).fetchone()
    summary = get_corpus_summary(case_id)
    graph = get_graph(case_id)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(
        name="SmallCell",
        parent=styles["BodyText"],
        fontName="Helvetica",
        fontSize=7,
        leading=9,
        alignment=TA_LEFT,
        wordWrap="CJK"
    ))
    styles.add(ParagraphStyle(
        name="SmallMuted",
        parent=styles["BodyText"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569")
    ))
    body = styles["BodyText"]
    body.leading = 14
    story = [
        Paragraph("ForensiQ AI — Investigation Report", styles["Title"]),
        Paragraph("Case metadata", styles["Heading2"]),
        _safe_paragraph(f"Case Number: {case['case_number']}", body),
        _safe_paragraph(f"Case Name: {case['name']}", body),
        _safe_paragraph(f"Status: {case['status']}", body),
        _safe_paragraph(f"Report Generated UTC: {generated_at.isoformat()}", styles["SmallMuted"]),
        _safe_paragraph(f"Description: {case['description'] or 'None provided'}", styles["SmallMuted"]),
        _safe_paragraph(f"Case created: {case['created_at']}", styles["SmallMuted"]),
        _safe_paragraph(
            f"Investigator Notes: {investigator_notes.strip() or 'None provided'}",
            body
        ),
        Spacer(1, 5 * mm),
        Paragraph("Executive &amp; Corpus Statistics", styles["Heading2"]),
        _safe_paragraph(summary["answer"], body),
        Spacer(1, 3 * mm),
        Paragraph("Observed evidence and analytical interpretation", styles["Heading3"]),
        Paragraph(
            "The counts and source references below are observations derived from imported records. "
            "Event categories and entity co-occurrences are application analyses and may be incomplete "
            "or incorrect; they are not proof of identity, communication, intent, or wrongdoing.",
            body
        ),
        Spacer(1, 3 * mm),
        Paragraph("Corpus statistics", styles["Heading3"])
    ]

    stats_rows = [
        ["Measure", "Result"],
        ["Evidence files", str(summary["total_evidence_files"])],
        ["Extracted records", str(summary["total_records"])],
        ["Timestamped records", str(summary["valid_timestamp_records"])],
        ["Untimestamped or invalid records", str(
            max(0, summary["total_records"] - summary["valid_timestamp_records"])
        )],
        ["Unique extracted entities", str(summary["distinct_entities"])],
        ["Records with missing timestamps", str(summary["missing_timestamp_records"])],
        ["Stored timestamps failing validation", str(summary["invalid_timestamp_records"])],
        ["Files with extraction errors", str(len(summary["extraction_failures"]))],
        ["Timeline range", (
            f"{summary['date_range']['start']} — {summary['date_range']['end']}"
            if summary["date_range"]["start"] else
            "Not comparable (mixed timestamp timezone information)"
            if summary["date_range"]["timezone_mixed"] else "Not available"
        )]
    ]
    stats_table = Table(stats_rows, colWidths=[72 * mm, 108 * mm], repeatRows=1)
    stats_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243247")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#94a3b8")),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")])
    ]))
    story.extend([stats_table, Spacer(1, 4 * mm), Paragraph("Event type distribution", styles["Heading2"])])
    event_rows = [["Event type", "Record count", "Example record citations"]]
    for event in summary["event_type_distribution"]:
        examples = ", ".join(
            f"Record #{item['record_id']} / Evidence #{item['evidence_id']} ({item['source_ref']})"
            for item in event["supporting_citations"]
        ) or "No example records"
        event_rows.append([
            _safe_paragraph(event["event_type"], styles["SmallCell"]),
            str(event["count"]),
            _safe_paragraph(examples, styles["SmallCell"])
        ])
    event_table = Table(event_rows, colWidths=[38 * mm, 24 * mm, 118 * mm], repeatRows=1)
    event_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243247")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#94a3b8")),
        ("FONTSIZE", (0, 0), (-1, -1), 7),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")])
    ]))
    story.extend([
        event_table,
        Spacer(1, 5 * mm),
        Paragraph("Evidence Inventory", styles["Heading2"])
    ])
    file_rows = [[
        _safe_paragraph("Evidence ID", styles["SmallCell"]),
        _safe_paragraph("Source filename", styles["SmallCell"]),
        _safe_paragraph("File type", styles["SmallCell"]),
        _safe_paragraph("Size (bytes)", styles["SmallCell"]),
        _safe_paragraph("Imported UTC", styles["SmallCell"]),
        _safe_paragraph("Records", styles["SmallCell"]),
        _safe_paragraph("Full SHA-256", styles["SmallCell"])
    ]]
    for item in files:
        file_rows.append([
            str(item["id"]),
            _safe_paragraph(item["filename"], styles["SmallCell"]),
            _safe_paragraph(item["file_type"], styles["SmallCell"]),
            str(item["size_bytes"]),
            _safe_paragraph(item["imported_at"], styles["SmallCell"]),
            str(item["record_count"]),
            _digest_paragraph(item["sha256"], styles["SmallCell"])
        ])
    file_table = Table(
        file_rows,
        colWidths=[10 * mm, 32 * mm, 12 * mm, 16 * mm, 29 * mm, 11 * mm, 66 * mm],
        repeatRows=1
    )
    file_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#243247")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#94a3b8")),
        ("FONTSIZE", (0, 0), (-1, -1), 6.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")])
    ]))
    story.append(file_table)
    if summary["data_quality_warnings"]:
        story.extend([Spacer(1, 4 * mm), Paragraph("Data-quality warnings", styles["Heading2"])])
        for warning in summary["data_quality_warnings"]:
            story.append(_safe_paragraph(f"• {warning}", body))

    story.extend([PageBreak(), Paragraph("Saved investigation findings", styles["Heading2"])])
    if findings:
        for finding in findings:
            citations = json.loads(finding["citations_json"])
            citation_text = "; ".join(
                f"Record #{item['record_id']} / Evidence #{item['evidence_id']} "
                f"({item['filename']} · {item['source_ref']})"
                for item in citations
            ) or "No supporting citations"
            story.extend([
                _safe_paragraph(f"Finding #{finding['id']} — {finding['created_at']} · {finding['mode']}", styles["Heading3"]),
                _safe_paragraph(f"Question: {finding['question']}", styles["SmallMuted"]),
                _safe_paragraph(finding["answer"], body),
                _safe_paragraph(f"Citations: {citation_text}", styles["SmallMuted"]),
                Spacer(1, 3 * mm)
            ])
    else:
        story.append(Paragraph("No saved investigation findings are available for this case.", body))

    story.extend([
        Spacer(1, 4 * mm),
        Paragraph("Key Entity &amp; Co-Occurrence Highlights", styles["Heading2"])
    ])
    if summary["top_entities"]:
        for entity in summary["top_entities"]:
            references = "; ".join(
                f"Record #{item['record_id']} · {item['filename']} · {item['source_ref']}"
                for item in entity["supporting_citations"]
            ) or "No sample source references"
            story.append(_safe_paragraph(
                f"{entity['type']}: {entity['value']} — observed in "
                f"{entity['record_count']} record(s). Supporting records: {references}",
                styles["SmallMuted"]
            ))
    else:
        story.append(Paragraph("No extracted entities are available for this case.", body))

    edge_summary = sorted(
        graph["edges"],
        key=lambda edge: (-edge["occurrence_count"], edge["source"], edge["target"])
    )[:10]
    story.append(_safe_paragraph(
        f"Relationship analysis found {len(graph['nodes'])} entity node(s) and "
        f"{len(graph['edges'])} co-occurrence edge(s). Edges mean entities were extracted "
        f"from the same source record; they do not establish a real-world relationship.",
        body
    ))
    if edge_summary:
        story.append(Spacer(1, 2 * mm))
        for edge in edge_summary:
            source_refs = "; ".join(
                f"Record #{item['record_id']} · {item['filename']} · {item['source_ref']}"
                for item in edge.get("sources", [])[:8]
            ) or "No supporting source references"
            story.append(_safe_paragraph(
                f"{edge['source']} ↔ {edge['target']} — {edge['occurrence_count']} record(s); "
                f"supporting sources: {source_refs}",
                styles["SmallMuted"]
            ))
    else:
        story.append(Paragraph("No co-occurring entity pairs are available for this case.", body))

    story.extend([
        Spacer(1, 5 * mm),
        Paragraph("Timeline Overview", styles["Heading2"])
    ])
    if timeline_events:
        first_event = timeline_events[0]
        last_event = latest_event
        story.append(_safe_paragraph(
            f"Earliest valid event: {first_event['timestamp_utc'] or first_event['timestamp']} "
            f"(Record #{first_event['record_id']}, {first_event['filename']}, "
            f"{first_event['source_ref']}).",
            body
        ))
        story.append(_safe_paragraph(
            f"Latest valid event: {last_event['timestamp_utc'] or last_event['timestamp']} "
            f"(Record #{last_event['record_id']}, {last_event['filename']}, "
            f"{last_event['source_ref']}).",
            body
        ))
        story.append(Paragraph("Sample chronological events", styles["Heading3"]))
        for event in timeline_events:
            story.append(_safe_paragraph(
                f"{event['timestamp_utc'] or event['timestamp']} · {event['event_type']} · "
                f"Record #{event['record_id']} · {event['filename']} · {event['source_ref']}",
                styles["SmallMuted"]
            ))
    else:
        story.append(Paragraph(
            "No valid timestamped events are available for this case.", body
        ))

    story.extend([
        Spacer(1, 5 * mm),
        Paragraph("Recent Audit Activity", styles["Heading2"])
    ])
    if recent_audit:
        for entry in recent_audit:
            story.append(_safe_paragraph(
                f"{entry['created_at']} · {entry['action']} · {entry['details']}",
                styles["SmallMuted"]
            ))
    else:
        story.append(Paragraph("No audit events are available for this case.", body))

    story.extend([
        Spacer(1, 5 * mm),
        Paragraph("Scope, Provenance &amp; Legal Limitations", styles["Heading2"]),
        Paragraph(
            "This report covers only the selected case and the records extracted from evidence files "
            "indexed at report-generation time. Counts, timestamps, entities, and relationships are "
            "derived from those records; parser references identify source locations where available "
            "and depend on the imported format. SHA-256 values support content comparison but do not "
            "establish authenticity or a legally valid chain of custody. Extraction may be incomplete "
            "or inaccurate, and co-occurrence does not prove identity, communication, intent, or "
            "wrongdoing. This report is an investigative aid, not a forensic certification, legal "
            "opinion, or determination of guilt. Preserve and independently verify the original evidence.",
            body
        )
    ])
    doc = SimpleDocTemplate(
        str(path),
        pagesize=A4,
        rightMargin=15 * mm,
        leftMargin=15 * mm,
        topMargin=15 * mm,
        bottomMargin=18 * mm,
        title=f"ForensiQ AI — Case {case_id} Investigation Report",
        author="ForensiQ AI"
    )
    doc.build(story, onFirstPage=_draw_page_number, onLaterPages=_draw_page_number)
    with connection() as conn:
        conn.execute(
            "INSERT INTO generated_reports(case_id, filename, generated_at) VALUES (?, ?, ?)",
            (case_id, filename, generated_at.isoformat())
        )
    audit("report_generated", f"report={filename}", case_id)
    return path
