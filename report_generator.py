from __future__ import annotations

from pathlib import Path
from io import BytesIO
from xml.sax.saxutils import escape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle


def write_report(scan: dict, reports_dir: Path) -> Path:
    reports_dir.mkdir(parents=True, exist_ok=True)
    path = reports_dir / f"scan-{scan['id']}.pdf"
    _build_report(scan, str(path))
    return path


def download_report(scan: dict) -> BytesIO:
    output = BytesIO()
    _build_report(scan, output)
    output.seek(0)
    return output


def _build_report(scan: dict, output: str | BytesIO) -> None:
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(
        output,
        pagesize=landscape(A4),
        rightMargin=24,
        leftMargin=24,
        topMargin=24,
        bottomMargin=24,
    )
    story = [
        Paragraph("Network Vulnerability Assessment", styles["Title"]),
        Paragraph(
            f"Target: {escape(str(scan['target']))} | Status: {escape(str(scan['status']))}", styles["Normal"]
        ),
        Spacer(1, 16),
    ]
    rows = [
        [
            "Host",
            "Port",
            "Service",
            "Risk",
            "Confidence",
            "CVSS / CVE",
            "Finding, impact, and action",
        ]
    ]
    for finding in scan.get("findings", []):
        finding_text = (
            f"<b>{escape(str(finding.get('title', '')))}</b><br/>"
            f"{escape(str(finding.get('description', '')))}<br/><br/>"
            f"<b>Impact:</b> {escape(str(finding.get('impact', '')))}<br/>"
            f"<b>Action:</b> {escape(str(finding.get('recommendation', '')))}"
        )
        rows.append(
            [
                str(finding.get("host", "")),
                str(finding.get("port", "")),
                str(finding.get("service", "")),
                str(finding.get("severity", "")),
                str(finding.get("confidence", "informational")),
                f"{finding.get('cvss', '')} {finding.get('cve_id', '')}".strip(),
                Paragraph(finding_text, styles["BodyText"]),
            ]
        )
    for row in rows[1:]:
        row[:-1] = [Paragraph(escape(value), styles["Normal"]) for value in row[:-1]]
    table = Table(
        rows,
        repeatRows=1,
        splitInRow=1,
        colWidths=[
            1.2 * inch,
            0.5 * inch,
            1.1 * inch,
            0.8 * inch,
            0.9 * inch,
            1.0 * inch,
            4.95 * inch,
        ],
    )
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17212b")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.lightgrey),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                (
                    "ROWBACKGROUNDS",
                    (0, 1),
                    (-1, -1),
                    [colors.white, colors.HexColor("#f2f6f5")],
                ),
            ]
        )
    )
    story.append(table)
    document.build(story)
