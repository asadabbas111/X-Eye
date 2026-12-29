"""Render one verified case snapshot to PDF, DOCX and STIX 2.1."""
from __future__ import annotations
import io
import json
import math
import csv
import re
from collections import Counter
from html import escape
from pathlib import Path
from docx import Document
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Inches, Pt, RGBColor
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Image, PageBreak, KeepTogether
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.utils import ImageReader
from PIL import Image as PILImage, ImageDraw
import stix2
from .store import canonical

LOGO = Path(__file__).with_name("static") / "x-eye-logo.png"
RED = "AC1D2D"
INK = "1D2531"
MUTED = "546173"
RULE = "E5E8ED"
PALE = "FFF0F1"

LIMITATIONS = ("Findings require investigator review. Shared indicators and model scores may have multiple explanations. "
               "OCR can introduce transcription errors. Characters that cannot be displayed appear as Unicode escape sequences. "
               "Model evaluation samples are small and may differ from the present case. "
               "Report formatting and provenance support review. Admissibility depends on the applicable proceedings and investigator testimony.")
UNSUPPORTED_REPORT_CHAR = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]")


def _report_text(value: str) -> str:
    return UNSUPPORTED_REPORT_CHAR.sub(lambda match: f"\\u{ord(match[0]):04x}", value)


def _pdf_text(value: str) -> str:
    return _report_text(value).encode("cp1252", errors="backslashreplace").decode("cp1252")


def _source_path(filename: str, location: dict) -> str:
    trail = [item.get("path", "") if isinstance(item, dict) else item
             for item in location.get("container", [])]
    return " / ".join(part for part in [filename, *trail] if part)


def citation_text(citation: dict, *, include_quote: bool = True) -> str:
    """Show the excerpt and its source pointer in readable report fields."""
    location = citation["location"]
    source = _source_path(citation["filename"], location)
    details = {key: value for key, value in location.items() if key != "container"}
    lines = [
        "Evidence excerpt" + (" (shortened)" if citation.get("excerpt_truncated") else ""),
        citation["quote"],
    ] if include_quote else []
    lines.extend([
        "Source " + source,
        f"Artifact {citation['artifact_id']} · Evidence receipt {citation['evidence_id']}",
        f"Characters {citation['start']}–{citation['end']} · SHA-256 {citation['sha256']}",
    ])
    if citation.get("timestamp"):
        lines.append("Recorded time " + citation["timestamp"])
    for member in location.get("container", []):
        if not isinstance(member, dict) or "partition_offset" not in member:
            continue
        disk_fields = ("partition_offset", "inode", "disk_offset", "recovery_method")
        lines.append("Disk location " + canonical({key: member[key] for key in disk_fields if key in member}))
    if details:
        lines.append("Location " + canonical(details))
    return "\n".join(lines)


def _evidence_category(item: dict) -> str:
    return "Image text (OCR)" if item.get("artifact_type") == "ocr_text" else item["category"]


def _evidence_preview(item: dict, number: int) -> str:
    source = _source_path(item["filename"], item["location"])
    quote = item["quote"] + (" …" if item.get("excerpt_truncated") else "")
    return f"EVIDENCE {number}  /  {_evidence_category(item)}\n{quote}\nSource file {source}"


def _timeline_entry(row: dict, receipts: dict) -> str:
    location = json.loads(row["location"]) if isinstance(row["location"], str) else row["location"]
    receipt = receipts.get(row["source_evidence_id"], {})
    source = _source_path(receipt.get("filename", row["source_evidence_id"]), location)
    return (f"{row['timestamp']}  /  {row['type'].replace('_', ' ')}\n"
            f"Source {source}\nArtifact {row['id']}")


CUSTODY_STAGES = {
    "evidence.received": ("Submitted copy", "Evidence Vault"),
    "evidence.legacy_imported": ("Prior evidence collection", "Evidence Vault"),
    "analysis.started": ("Evidence Vault", "Forensic processing"),
    "analysis.completed": ("Forensic processing", "Case findings"),
    "analysis.failed": ("Forensic processing", "Failed analysis record"),
    "ai.started": ("Case findings", "Local AI analysis"),
    "ai.completed": ("Local AI analysis", "Case review"),
    "report.exported": ("Case review", "Report export"),
    "case.exported": ("Case workspace", "Case export"),
    "package.import_completed": ("Source case package", "Destination case"),
}


def _custody_entries(data: dict, appendix: bool) -> list[str]:
    names = {row["id"]: row["filename"] for row in data["evidence"]}
    entries = []
    for event in sorted(data["custody"], key=lambda row: row["seq"]):
        action = event["action"]
        details = json.loads(event["details"]) if isinstance(event["details"], str) else event["details"]
        stages = CUSTODY_STAGES.get(action)
        if action == "integrity.verified":
            purpose = str(details.get("purpose", ""))
            destination = ("Verified download copy" if purpose == "download" else
                           "Local AI verification" if purpose.startswith("local-ai:") else
                           "Verified forensic working copy" if purpose.startswith("analysis:") else
                           "Integrity verification")
            stages = "Evidence Vault", destination
        if action == "case.transfer_documented":
            stages = details["from"], details["to"]
        if action in {"case.merge", "case.split"} and details.get("source") and details.get("target"):
            stages = "Case " + details["source"], "Case " + details["target"]
        if not stages:
            continue
        if action == "case.transfer_documented" and details.get("transferred_at"):
            at = details["transferred_at"]
        else:
            at = event["at"]
        evidence = names.get(event["evidence_id"])
        line = f"{at}  /  {action.replace('.', ' ').replace('_', ' ')}\nFrom {stages[0]}\nTo {stages[1]}"
        if evidence:
            line += "\nEvidence " + evidence
        if action == "case.transfer_documented":
            line += "\nTransfer record entered " + event["at"]
        if details.get("source_evidence"):
            line += "\nSource receipt " + details["source_evidence"]
        if details.get("target_evidence"):
            line += "\nDestination receipt " + details["target_evidence"]
        line += f"\nAudit entry {event['seq']}  /  Account {event['actor_id'] or 'system'}"
        entries.append((at, action, line))
    entries.sort(key=lambda entry: entry[0])
    if not appendix and len(entries) > 14:
        important = [entry for entry in entries if entry[1] in {
            "case.transfer_documented", "case.merge", "case.split", "package.import_completed",
            "evidence.received", "analysis.completed",
        }]
        included = set(important[:8] + important[-4:] + entries[:2] + entries[-2:])
        omitted = len(entries) - len(included)
        lines = [entry[2] for entry in entries if entry in included]
        if omitted:
            lines.append(f"{omitted} additional recorded steps are available in the full evidence appendix.")
        return lines
    return [line for _, _, line in entries]


def graph_image(graph: dict) -> bytes:
    """Draw a reproducible local relationship diagram without external assets."""
    image = PILImage.new("RGB", (1200, 620), "white")
    draw = ImageDraw.Draw(image)
    nodes = graph.get("nodes", [])[:24]
    positions = {node["id"]: (600 + 235*math.cos(i*2*math.pi/max(1,len(nodes))),
                              300 + 235*math.sin(i*2*math.pi/max(1,len(nodes)))) for i,node in enumerate(nodes)}
    for edge in graph.get("edges", []):
        if edge["source"] in positions and edge["target"] in positions:
            draw.line([positions[edge["source"]],positions[edge["target"]]], fill="#9a6670", width=3)
    for index,node in enumerate(nodes):
        x,y=positions[node["id"]]
        draw.ellipse((x-12,y-12,x+12,y+12),fill="#" + RED)
        draw.text((x+15,y-6),str(index+1),fill="black")
    if not nodes:
        draw.text((30,30),"No qualifying relationships in the authorized graph.", fill="black")
    stream=io.BytesIO()
    image.save(stream,format="PNG")
    return stream.getvalue()


def sections(data: dict, graph: dict, *, appendix: bool = True) -> list[tuple[str,list[str]]]:
    """Use the same report content for both document formats."""
    case=data["case"]
    storage = {row["id"]: row for row in data["evidence"]}
    counts = Counter(row["type"] for row in data["artifacts"])
    disk_items = set()
    for row in data["artifacts"]:
        if row["type"] != "file_inventory":
            continue
        location = json.loads(row["location"]) if isinstance(row["location"], str) else row["location"]
        container = location.get("container") or []
        if container and isinstance(first := container[0], dict) and first.get("archive_member") is False:
            receipt = storage.get(row["source_evidence_id"], {})
            disk_items.add((receipt.get("sha256"), first.get("partition"), first.get("path"), first.get("stream")))
    summary = [
        f"The case contains {len(data['evidence']):,} evidence submissions and "
        f"{len(data['artifacts']):,} observations. These are stored records and can include repeated observations.",
    ]
    if disk_items:
        summary.append(f"The disk analysis inventoried {len(disk_items):,} distinct file or stream entries. "
                       "The technical section records the input files and where the findings came from.")
    if counts["memory_dump"]:
        summary.append(f"The case contains structured observations from {counts['memory_dump']:,} Windows process "
                       "memory dumps. See Memory dump findings for the recorded process information and review leads.")
    readable = [label for label, types in (
        ("email", ("mail_body", "mail_header")), ("messages", ("chat_message", "chat_field")),
        ("browser activity", ("browser_visit",)), ("document or file text", ("document_text", "text", "ocr_text")),
    ) if any(counts[kind] for kind in types)]
    if readable:
        summary.append("The recorded material includes " + ", ".join(readable) + ".")
    if any(event["action"] == "case.transfer_documented" for event in data["custody"]):
        summary.append("A verified evidence copy was transferred between workspaces. The chain of custody records "
                       "where it came from, where it went, and when it arrived.")
    summary.append("Start with the marked excerpts. Use their evidence numbers to find the exact source references "
                   "in Technical analysis. AI findings identify material for investigator review.")
    material = [("Case overview", summary)]
    technical = [
        ("Technical analysis", [
            "Verify the evidence using the file hashes and receipt IDs below. Match a marked excerpt to its source "
            "using the evidence number, file path, artifact ID, and character range.",
            "Case snapshot SHA-256 " + data["snapshot_sha256"],
        ]),
        ("Case metadata", [
            f"Case ID {case['id']}",
            f"Status {data['details'].get('status', 'unrecorded')}  /  Priority {data['details'].get('priority', 'unrecorded')}",
            f"Opened {case['created_at']}",
        ]),
        ("Investigator notes", [row["body"] for row in data["notes"]] or ["No investigator notes recorded."]),
        ("Evidence inventory", [f"{row['filename']}\nReceipt {row['id']}\nSHA-256 {row['sha256']}\nMD5 {row['md5']}\n{row['byte_count']} bytes received {row['created_at']}"
                                 for row in data["evidence"]] or ["No evidence received."]),
        ("Chain of custody", [
            "The timeline shows recorded handling in X-Eye. Investigator notes document reported handling outside the workspace.",
            *(_custody_entries(data, appendix) or ["No case custody entries."]),
        ]),
        ("Timeline", [_timeline_entry(row, storage)
                      for row in sorted((row for row in data["artifacts"] if row["timestamp"]),
                                        key=lambda row:(row["timestamp"],row["id"]))[:None if appendix else 8]]
                     or ["Insufficient dated evidence."]),
    ]
    ai=[]
    highlights=[]
    known={row["id"] for row in [*data["artifacts"],*data.get("cited_artifacts",[])]}
    for run in data["ai"]:
        report=json.loads(run["result"])
        if report.get("evidence_highlights"):
            highlights = report["evidence_highlights"]
        for claim in report.get("claims",[]):
            if not claim.get("citations") or any(citation.get("artifact_id") not in known for citation in claim["citations"]):
                raise ValueError("AI finding contains an unavailable citation.")
            citations = "\n\n".join(citation_text(citation) for citation in claim["citations"])
            ai.append(f"AI-GENERATED INFERENCE\n{claim['statement']}\nConfidence {100*claim['confidence']:.1f}%. Model {claim['model']} version {claim['version']}.\n{citations}")
    if any(item.get("artifact_id") not in known for item in highlights):
        raise ValueError("Evidence highlight contains an unavailable citation.")
    material.append(("Marked evidence", [
        _evidence_preview(item, number)
        for number, item in enumerate(highlights, 1)
    ] or ["Run Analyze evidence or Summarize to mark source excerpts for this report."]))
    technical[1:1] = [("Marked evidence source references", [
        f"EVIDENCE {number}  /  {_evidence_category(item)}\n{citation_text(item, include_quote=False)}"
        for number, item in enumerate(highlights, 1)
    ] or ["No marked source references."])]
    if counts["memory_dump"]:
        memory_types = ("memory_dump", "memory_process", "memory_system", "memory_exception", "memory_map", "memory_region")
        memory_rows = [row for row in data["artifacts"] if row["type"] in memory_types]
        memory_rows.sort(key=lambda row: (memory_types.index(row["type"]), row["created_at"], row["id"]))
        findings = ["These observations come directly from minidump records. A memory protection review lead alone "
                    "does not establish malicious activity."]
        for row in memory_rows[:None if appendix else 24]:
            receipt = storage[row["source_evidence_id"]]
            location = json.loads(row["location"]) if isinstance(row["location"], str) else row["location"]
            findings.append(f"{row['value']}\nSource {receipt['filename']} · receipt {row['source_evidence_id']} · "
                            f"artifact {row['id']}\nStream {location.get('stream_type')} · file byte offset "
                            f"{location.get('byte_offset')} · SHA-256 {receipt['sha256']}")
        if not appendix and len(memory_rows) > 24:
            findings.append(f"See the full evidence appendix for {len(memory_rows) - 24} more memory findings.")
        technical.append(("Memory dump findings", findings))
    memory_warnings = [f"{entry['filename']} · {warning}" for entry in data.get("memory_scan_warnings", [])
                       for warning in dict.fromkeys(entry["warnings"])]
    if memory_warnings:
        technical.append(("Memory dump coverage warnings", memory_warnings if appendix else memory_warnings[:20]))
    technical.append(("AI-GENERATED analysis and confidence",(ai if appendix else ai[-6:]) or [
        "Review the marked evidence above." if highlights else "Insufficient evidence. No completed AI findings."
    ]))
    versions=[json.loads(run["model_versions"] or "{}") for run in data["ai"]]
    registry=Path(__file__).resolve().parents[1]/"models/registry.json"
    models=json.loads(registry.read_bytes())["models"]
    disk_warnings = []
    for entry in data.get("disk_scan_warnings", []):
        counts = Counter(entry["warnings"])
        priority = sorted(counts, key=lambda warning: (
            warning != "disk_scan_time_limit",
            not (warning.endswith("_limit") or warning.startswith(("limit_at:", "disk_carving_candidate_limit:"))),
        ))
        for warning in priority:
            suffix = f" ({counts[warning]} occurrences)" if counts[warning] > 1 else ""
            disk_warnings.append(f"{entry['filename']} · {warning}{suffix}")
    if disk_warnings:
        technical.append(("Disk scan warnings", disk_warnings if appendix else disk_warnings[:20]))
        if not appendix and len(disk_warnings) > 20:
            technical[-1][1].append(f"See the full evidence appendix for {len(disk_warnings) - 20} more warnings.")
    technical.extend([
        ("Methodology and model evaluation", ["Read-only evidence vault. SHA-256 and MD5 verification before export. "
            "Deterministic parsers and indicator validation. Local model inference and cited graph scoring.",
            "Methods recorded " + ", ".join(sorted({row["extraction_method"] for row in data["artifacts"]})),
            *[f"{name}  /  version {entry['version']}" for name, entry in models.items()],
            *([name+" "+canonical({"version":entry["version"],"metrics":entry.get("metrics",{})})
               for name,entry in models.items()] if appendix else [])]),
        ("Limitations", [LIMITATIONS]),
        ("Case provenance", [canonical(row) for row in data["lineage"]] or ["No merge or split lineage."]),
        ("Investigator sign-off", [canonical(row) for row in data["signoffs"]
                                   if row["snapshot_sha256"]==data["snapshot_sha256"]] or
                                  ["UNSIGNED. Investigator approval of this snapshot is pending."]),
        ("Audit verification", [canonical(data["audit_head"]), "The case excerpt belongs to a global hash chain. Verify the original workspace ledger for the complete chain."])
    ])
    if appendix:
        technical.extend([
            ("Evidence appendix", ["The following records contain the full findings, custody entries, and relationship data in this snapshot."]),
            ("Deterministic findings", [
                f"Artifact {row['id']}\n{row['type']} - {row['value']}\nSource evidence {row['source_evidence_id']} at {row['location']}\n"
                f"Method {row['extraction_method']}. Confidence {100*row['confidence']:.1f}%." for row in data["artifacts"]
            ] or ["Insufficient evidence."]),
            ("Complete audit excerpt", [canonical(row) for row in data["custody"]] or ["No case custody entries."]),
            ("Recorded model versions", [canonical(versions)]),
            ("Historical source artifacts cited by AI", [canonical(row) for row in data.get("cited_artifacts", [])]
             or ["No historical AI source artifacts."]),
            ("Relationship graph", ["AI-GENERATED relationship hypotheses. Scores indicate possible links.",
                                    *[canonical(edge) for edge in graph.get("edges", [])],
                                    *[f"{i+1}. {row['label']} ({row['id']})" for i, row in enumerate(graph.get("nodes", [])[:24])]]),
        ])
    else:
        technical.append(("Full case records", ["In Reports & Exports, request the full evidence appendix or export the case as JSON "
                                                "for the complete findings, timeline, and audit excerpt."]))
    material.extend(technical)
    return material


def render(data: dict, graph: dict, format: str, *, appendix: bool = True) -> bytes:
    """Generate a paginated formal report with visible AI labels and source IDs."""
    content=sections(data,graph,appendix=appendix)
    title = _report_text(data["case"]["title"])
    image=graph_image(graph) if appendix else None
    stream=io.BytesIO()
    breaks = {"Technical analysis", "Evidence appendix"}
    if format=="pdf":
        styles=getSampleStyleSheet()
        styles["Title"].alignment = TA_LEFT
        styles["Title"].fontSize = 29
        styles["Title"].leading = 33
        styles["Title"].textColor = colors.HexColor("#" + INK)
        styles["Heading1"].textColor = colors.HexColor("#" + RED)
        styles["Heading1"].fontSize = 16
        styles["Heading1"].leading = 20
        styles["Heading2"].textColor = colors.HexColor("#" + INK)
        body_style = styles["BodyText"]
        body_style.fontName = "Helvetica"
        body_style.fontSize = 10
        body_style.leading = 14
        body_style.textColor = colors.HexColor("#" + INK)
        body_style.spaceAfter = 8
        body_style.splitLongWords = True
        marker_style = ParagraphStyle("XEye evidence marker", parent=body_style,
                                      backColor=colors.HexColor("#" + PALE), borderPadding=5,
                                      textColor=colors.HexColor("#" + RED), spaceBefore=3)
        styles["Heading3"].textColor = colors.HexColor("#" + RED)
        logo = Image(str(LOGO), width=64, height=64)
        logo.hAlign = "LEFT"
        flow=[
            logo, Spacer(1, 14), Paragraph("X-EYE FORENSIC CASE REPORT", styles["Heading3"]),
            Paragraph(escape(_pdf_text(title)), styles["Title"]),
            Paragraph("Case ID " + escape(data["case"]["id"]), body_style), Spacer(1, 10),
        ]
        technical = False
        for heading,lines in content:
            if heading in breaks:
                flow.append(PageBreak())
                technical = True
            style = "Heading2" if technical and heading not in breaks else "Heading1"
            flow.append(Paragraph(escape(heading),styles[style]))
            if heading=="Relationship graph" and image is not None:
                flow.append(Image(io.BytesIO(image),width=450,height=232.5))
            for line in lines:
                body = escape(_pdf_text(line)).replace("\n","<br/>")
                if line.startswith("EVIDENCE ") or heading == "Chain of custody" and re.match(r"\d{4}-", line):
                    label, _, excerpt = body.partition("<br/>")
                    card = [
                        Paragraph(f"<b>{label}</b>", marker_style),
                        Paragraph(excerpt, body_style),
                    ]
                    flow.append(KeepTogether(card))
                else:
                    flow.append(Paragraph(body, body_style))
        def footer(canvas,document):
            width, height = document.pagesize
            canvas.setFillColor(colors.HexColor("#" + RED))
            canvas.rect(0, height - 5, width, 5, fill=1, stroke=0)
            canvas.setFont("Helvetica-Bold", 8)
            canvas.drawString(54, height - 30, "X-EYE")
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#" + MUTED))
            canvas.drawRightString(width - 54, height - 30, "FORENSIC CASE REPORT")
            canvas.setStrokeColor(colors.HexColor("#" + RULE))
            canvas.line(54, 42, width - 54, 42)
            canvas.drawString(54, 29, "Case " + data["case"]["id"])
            canvas.drawRightString(width - 54, 29, f"Page {document.page}")
        SimpleDocTemplate(stream,topMargin=52,bottomMargin=55,leftMargin=54,rightMargin=54,
                          title=title, author="X-Eye").build(flow,onFirstPage=footer,onLaterPages=footer)
    else:
        doc=Document()
        section = doc.sections[0]
        section.top_margin = Inches(.75)
        section.bottom_margin = Inches(.75)
        section.left_margin = Inches(.75)
        section.right_margin = Inches(.75)
        section.header_distance = Inches(.32)
        section.footer_distance = Inches(.32)
        doc.core_properties.title = title
        doc.core_properties.author = "X-Eye"
        normal=doc.styles["Normal"]
        normal.font.name="Arial"
        normal.font.size=Pt(10.5)
        normal.font.color.rgb=RGBColor.from_string(INK)
        normal.paragraph_format.space_after=Pt(7)
        for style, size, shade in (("Title", 29, INK), ("Heading 1", 16, RED), ("Heading 2", 12, INK)):
            heading_style = doc.styles[style]
            heading_style.font.name = "Arial"
            heading_style.font.size = Pt(size)
            heading_style.font.color.rgb = RGBColor.from_string(shade)
            heading_style.paragraph_format.keep_with_next = True
        header = section.header.paragraphs[0].add_run("X-EYE    FORENSIC CASE REPORT")
        header.bold = True
        header.font.color.rgb = RGBColor.from_string(RED)
        header.font.size = Pt(8)
        page_footer = section.footer.paragraphs[0]
        page_footer.add_run("Case " + data["case"]["id"] + "    Page ").font.size = Pt(8)
        page_field = OxmlElement("w:fldSimple")
        page_field.set(qn("w:instr"), "PAGE")
        page_footer._p.append(page_field)
        doc.add_picture(str(LOGO), width=Inches(.89))
        label = doc.add_paragraph().add_run("X-EYE FORENSIC CASE REPORT")
        label.bold = True
        label.font.color.rgb = RGBColor.from_string(RED)
        doc.add_heading(title, 0)
        doc.add_paragraph("Case ID " + data["case"]["id"])
        technical = False
        for heading,lines in content:
            if heading in breaks:
                technical = True
            name = doc.add_heading(heading,2 if technical and heading not in breaks else 1)
            if heading in breaks:
                name.paragraph_format.page_break_before = True
            if heading=="Relationship graph" and image is not None:
                doc.add_picture(io.BytesIO(image),width=Inches(6.25))
            for line in lines:
                line = _report_text(line)
                if line.startswith("EVIDENCE ") or heading == "Chain of custody" and re.match(r"\d{4}-", line):
                    label, _, excerpt = line.partition("\n")
                    paragraph = doc.add_paragraph()
                    paragraph.paragraph_format.keep_with_next = True
                    paragraph.paragraph_format.space_after = Pt(3)
                    shading = OxmlElement("w:shd")
                    shading.set(qn("w:fill"), PALE)
                    paragraph._p.get_or_add_pPr().append(shading)
                    marker = paragraph.add_run(label)
                    marker.bold = True
                    marker.font.color.rgb = RGBColor.from_string(RED)
                    doc.add_paragraph(excerpt).paragraph_format.keep_together = True
                else:
                    doc.add_paragraph(line)
        doc.save(stream)
    return stream.getvalue()


def stix_export(data: dict) -> str:
    """Represent observations as STIX SCOs with validated evidence references."""
    objects=[]
    for artifact in data["artifacts"]:
        kind,value=artifact["type"],artifact["normalized_value"]
        try:
            if kind=="ipv4":
                obj=stix2.IPv4Address(value=value)
            elif kind=="ipv6":
                obj=stix2.IPv6Address(value=value)
            elif kind=="domain":
                obj=stix2.DomainName(value=value)
            elif kind=="email":
                obj=stix2.EmailAddress(value=value)
            elif kind=="url":
                obj=stix2.URL(value=value)
            elif kind in {"md5","sha1","sha256"}:
                obj=stix2.File(hashes={dict(md5="MD5",sha1="SHA-1",sha256="SHA-256")[kind]:value})
            else:
                continue
        except (ValueError, stix2.exceptions.STIXError):
            continue
        if obj.id not in {row.id for row in objects}:
            objects.append(obj)
        note=stix2.Note(abstract="Evidence observation",
                       content=canonical({key:artifact[key] for key in ("id","source_evidence_id","location","extraction_method","confidence")}),
                       object_refs=[obj.id])
        objects.append(note)
    grouping=stix2.Grouping(name=data["case"]["title"],context="suspicious-activity",
                            description="Case snapshot SHA-256 "+data["snapshot_sha256"],
                            object_refs=[obj.id for obj in objects] or
                            [stix2.Identity(name="X-Eye local investigator",identity_class="organization").id])
    if not objects:
        identity=stix2.Identity(id=grouping.object_refs[0],name="X-Eye local investigator",identity_class="organization")
        objects.append(identity)
    objects.append(grouping)
    text=stix2.Bundle(objects=objects).serialize(pretty=True)
    stix2.parse(text,allow_custom=False)
    from stix2validator import validate_string, ValidationOptions
    result=validate_string(text,ValidationOptions(version="2.1",strict=False))
    if not result.is_valid:
        raise ValueError("STIX validation failed: "+str(result.errors))
    return text

