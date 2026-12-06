import json
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.styles import ParagraphStyle
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    PageBreak
)
from reportlab.graphics.shapes import (
    Drawing,
    Rect,
    String
)

NAVY = colors.HexColor("#10243A")
BLUE = colors.HexColor("#245B91")
GREY = colors.HexColor("#526477")
LIGHT = colors.HexColor("#EDF2F7")

PALETTE = {
    "ACTION": "#DC2626",
    "REVIEW": "#D97706",
    "VERIFY": "#2563EB",
    "NONE": "#16A34A"
}


def footer(canvas, doc):
    width, height = A4

    canvas.saveState()

    canvas.setStrokeColor(LIGHT)
    canvas.line(42, 42, width - 42, 42)

    canvas.setFillColor(GREY)
    canvas.setFont("Helvetica", 8)

    canvas.drawString(
        42, 28,
        "ReconX | Confidential - Local Lab Assessment"
    )

    canvas.drawRightString(
        width - 42, 28,
        f"Page {doc.page}"
    )

    canvas.restoreState()


def priority_chart(counts):
    drawing = Drawing(450, 132)

    maximum = max(
        1,
        max(counts.values(), default=0)
    )

    for index, label in enumerate(PALETTE):
        value = counts.get(label, 0)
        y = 105 - index * 30

        drawing.add(
            String(
                0, y + 5, label,
                fontSize=10,
                fillColor=NAVY
            )
        )

        drawing.add(
            Rect(
                80, y, 300, 17,
                fillColor=LIGHT,
                strokeColor=None
            )
        )

        if value:
            drawing.add(
                Rect(
                    80, y,
                    300 * value / maximum, 17,
                    fillColor=colors.HexColor(
                        PALETTE[label]
                    ),
                    strokeColor=None
                )
            )

        drawing.add(
            String(
                393, y + 4, str(value),
                fontSize=10,
                fillColor=NAVY
            )
        )

    return drawing


def generate_pdf(filename, output, author):
    data = json.loads(
        Path(filename).read_text(encoding="utf-8")
    )

    if data.get("type") != "reconx-assessment":
        raise ValueError(
            "Input must be a unified ReconX assessment."
        )

    output = Path(output)

    if output.suffix.lower() != ".pdf":
        raise ValueError("Output must be a PDF file.")

    output.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    styles = getSampleStyleSheet()

    styles.add(ParagraphStyle(
        name="Cover",
        fontName="Helvetica-Bold",
        fontSize=36,
        leading=42,
        textColor=NAVY,
        spaceAfter=20
    ))

    styles["Heading1"].textColor = NAVY
    styles["Heading1"].spaceAfter = 14

    styles["Heading2"].textColor = BLUE
    styles["Heading2"].spaceBefore = 14

    styles["BodyText"].fontSize = 10
    styles["BodyText"].leading = 15

    story = []

    def paragraph(text, style="BodyText"):
        story.append(
            Paragraph(escape(str(text)), styles[style])
        )
        story.append(Spacer(1, 7))

    def heading(text):
        paragraph(text, "Heading1")

    def subheading(text):
        paragraph(text, "Heading2")

    def table(rows, widths):
        converted = [
            [
                Paragraph(
                    escape(str(value)),
                    styles["BodyText"]
                )
                for value in row
            ]
            for row in rows
        ]

        item = Table(
            converted,
            colWidths=widths,
            repeatRows=1
        )

        item.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), LIGHT),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
            ("TOPPADDING", (0, 0), (-1, -1), 9),
            ("LEFTPADDING", (0, 0), (-1, -1), 8),
            ("LINEBELOW", (0, 0), (-1, 0), 1, BLUE),
            ("LINEBELOW", (0, 1), (-1, -1), 0.4, LIGHT)
        ]))

        story.append(item)
        story.append(Spacer(1, 14))

    summary = data["summary"]
    counts = summary["priority_counts"]

    # Cover page
    story.append(Spacer(1, 125))

    paragraph("RECONX", "Cover")
    heading("Security Assessment Report")

    paragraph(
        "Vulnerability Assessment and "
        "Security Configuration Review"
    )

    story.append(Spacer(1, 35))

    table([
        ["Report information", "Details"],
        ["Prepared by", author],
        ["Assessment scope", "Authorized local lab"],
        ["Assessment timestamp", data["timestamp"]],
        ["Framework version", "0.1.0"],
        ["Classification", "Confidential"]
    ], [150, 345])

    paragraph(
        "This report documents observed security controls, "
        "configuration weaknesses and reference vulnerability "
        "intelligence. It is not a certification of security."
    )

    story.append(PageBreak())

    # Executive summary
    heading("1. Executive Summary")

    paragraph(
        f'ReconX consolidated {len(data["sources"])} '
        f'assessment reports and evaluated '
        f'{summary["control_checks"]} unique control checks.'
    )

    table([
        ["Assessment metric", "Count"],
        ["Security control checks", summary["control_checks"]],
        ["Action required", counts.get("ACTION", 0)],
        ["Requires review", counts.get("REVIEW", 0)],
        ["Requires verification", counts.get("VERIFY", 0)],
        ["No assigned action", counts.get("NONE", 0)],
        ["Reference CVE candidates", summary["cve_candidates"]]
    ], [365, 130])

    subheading("Remediation Priority Distribution")

    story.append(priority_chart(counts))

    paragraph(
        "Priority categories are ReconX workflow labels, "
        "not CVSS severity scores."
    )

    # Scope and methodology
    heading("2. Scope and Methodology")

    paragraph(
        "The assessment covers local network inventory, "
        "HTTP/TLS security controls and Linux configuration. "
        "Public vulnerability intelligence is included "
        "separately for reference."
    )

    for method in [
        "Network inventory: Nmap XML evidence analysis.",
        "CVE intelligence: NVD records and published CVSS scores.",
        "HTTP/TLS: Header and certificate configuration checks.",
        "Linux: Read-only system configuration auditing.",
        "Risk analysis: Evidence consolidation and prioritization."
    ]:
        paragraph(method)

    subheading("Source Reports")

    for source in data["sources"]:
        paragraph(Path(source["file"]).name)

    # Findings
    story.append(PageBreak())
    heading("3. Security Findings")

    paragraph(
        "The following observations require remediation, "
        "review or additional verification."
    )

    pending = [
        check for check in data["checks"]
        if check["priority"] != "NONE"
    ]

    if not pending:
        paragraph(
            "No action, review or verification items "
            "were recorded by the implemented checks."
        )

    for check in pending:
        subheading(
            f'{check["id"]} - {check["priority"]}'
        )

        table([
            ["Field", "Assessment result"],
            ["Target", check["target"]],
            ["Status", check["status"]],
            ["Evidence", check["evidence"]],
            ["Recommendation", check["recommendation"]]
        ], [115, 380])

    # Control register
    heading("4. Security Control Register")

    table(
        [["Control ID", "Status", "Target"]] + [
            [
                check["id"],
                check["status"],
                check["target"]
            ]
            for check in data["checks"]
        ],
        [100, 95, 300]
    )

    # Network inventory
    heading("5. Network Inventory")

    for inventory in data["inventories"]:
        paragraph(
            f'Source: {Path(inventory["source"]).name}'
        )

        paragraph(
            f'Hosts reported: {inventory["total_hosts"]}'
        )

        paragraph(
            f'Open ports reported: {inventory["open_ports"]}'
        )

    paragraph(
        "An open port does not independently establish "
        "the presence of a vulnerability."
    )

    # CVE intelligence
    story.append(PageBreak())

    heading("6. Reference Vulnerability Intelligence")

    paragraph(
        "These records are potential software matches. "
        "They are not confirmed vulnerabilities affecting "
        "the assessed local host."
    )

    if not data["cve_candidates"]:
        paragraph("No reference CVE candidates included.")

    for candidate in data["cve_candidates"]:
        subheading(candidate["id"])

        cvss = candidate["cvss"]

        paragraph(f'CPE: {candidate["cpe"]}')

        paragraph(
            f'CVSS: {cvss.get("score")} | '
            f'Severity: {cvss.get("severity")} | '
            f'Version: {cvss.get("version")}'
        )

        paragraph(candidate["description"])

        paragraph(f'Reference: {candidate["reference"]}')

    # Limitations
    heading("7. Assessment Limitations")

    for limitation in [
        "This assessment is restricted to supplied evidence "
        "and local lab checks.",

        "No exploitation was performed.",

        "CVE candidates require software identity and "
        "applicability verification.",

        "Unknown results indicate insufficient evidence.",

        "Header presence does not establish complete "
        "application security.",

        "ReconX does not calculate organization-specific "
        "business risk.",

        "The results represent a point-in-time assessment."
    ]:
        paragraph(limitation)

    subheading("Recommended Next Steps")

    paragraph(
        "Review outstanding findings, validate unknown "
        "controls, apply approved remediation and repeat "
        "the assessment to measure improvements."
    )

    paragraph("End of assessment report.")

    doc = SimpleDocTemplate(
        str(output),
        pagesize=A4,
        rightMargin=50,
        leftMargin=50,
        topMargin=48,
        bottomMargin=58,
        title="ReconX Security Assessment Report",
        author=author
    )

    doc.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    print(f"[+] PDF report generated: {output}")
