
import json
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.graphics.shapes import Drawing, Rect, String
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)

NAVY = colors.HexColor('#172B42')
TEAL = colors.HexColor('#087E8B')
SLATE = colors.HexColor('#526477')


def clean(value, limit=600):
    text = str(value)
    text = ''.join(c if c.isprintable() else ' ' for c in text)
    if len(text) > limit:
        text = text[:limit] + '... [see JSON]'
    return escape(text)


def priority_chart(checks):
    counts = Counter(c['priority'] for c in checks)
    palette = {
        'ACTION': '#B42318', 'REVIEW': '#B45309',
        'VERIFY': '#526477', 'NONE': '#16805B'
    }
    maximum = max([1, *counts.values()])
    drawing = Drawing(493, 103)
    for index, (name, color) in enumerate(palette.items()):
        y = 77 - index * 23
        count = counts[name]
        drawing.add(String(0, y + 3, name, fontName="Helvetica", fontSize=9, fillColor=NAVY))
        drawing.add(Rect(75, y, 360, 13, fillColor=colors.HexColor('#EDF1F5'), strokeColor=None))
        if count:
            drawing.add(Rect(75, y, 360 * count / maximum, 13, fillColor=colors.HexColor(color), strokeColor=None))
        drawing.add(String(450, y + 3, str(count), fontName="Helvetica", fontSize=10, fillColor=NAVY))
    return drawing


def generate_pdf(input_file, output_file):
    source = Path(input_file)
    output = Path(output_file)
    if output.suffix.lower() != '.pdf':
        raise ValueError('Output must have a .pdf extension.')
    if source.resolve() == output.resolve():
        raise ValueError('Input and output must be different files.')
    data = json.loads(source.read_text(encoding='utf-8'))
    if not isinstance(data, dict) or data.get('type') != 'reconx-assessment':
        raise ValueError('Input must be a unified ReconX risk report.')

    checks = data['checks']
    cves = data['cve_candidates']
    inventories = data['inventories']
    sources = data['sources']
    output.parent.mkdir(parents=True, exist_ok=True)

    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle('RXTitle', fontName='Helvetica-Bold', fontSize=26, leading=31, textColor=NAVY, spaceAfter=8))
    styles.add(ParagraphStyle('RXHeading', fontName='Helvetica-Bold', fontSize=14, leading=18, textColor=TEAL, spaceBefore=14, spaceAfter=7, keepWithNext=True))
    styles.add(ParagraphStyle('RXBody', fontName='Helvetica', fontSize=10, leading=15, textColor=NAVY, spaceAfter=6))
    styles.add(ParagraphStyle('RXCell', fontName='Helvetica', fontSize=9, leading=12, textColor=NAVY, splitLongWords=True))
    styles.add(ParagraphStyle('RXHeader', parent=styles['RXCell'], fontName='Helvetica-Bold', textColor=colors.white))

    story = []

    def paragraph(value, style='RXBody'):
        story.append(Paragraph(value, styles[style]))

    def heading(value):
        paragraph(value, 'RXHeading')

    def table(headers, rows, widths):
        cells = [[Paragraph(clean(h), styles['RXHeader']) for h in headers]]
        cells += [[Paragraph(str(v), styles['RXCell']) for v in row] for row in rows]
        result = Table(cells, colWidths=widths, repeatRows=1, hAlign='LEFT')
        result.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), NAVY),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#F1F5F8')]),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
            ('TOPPADDING', (0, 0), (-1, -1), 7),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 7),
            ('LEFTPADDING', (0, 0), (-1, -1), 7),
            ('RIGHTPADDING', (0, 0), (-1, -1), 7),
            ('LINEBELOW', (0, 0), (-1, 0), 0.5, TEAL),
        ]))
        story.append(result)
        story.append(Spacer(1, 8))

    paragraph('RECONX', 'RXTitle')
    paragraph('<b>Security Assessment Report | Local lab portfolio</b>')
    paragraph('Assessment generated: ' + clean(data['timestamp'], 100))
    paragraph('Prepared from imported assessment evidence. Not a certification of security.')

    heading('01 / Executive summary')
    counts = Counter(c['status'] for c in checks)
    table(['Metric', 'Count'], [
        ['Source reports', str(len(sources))],
        ['Unique control checks', str(len(checks))],
        ['Failed controls', str(counts['FAIL'])],
        ['Controls requiring review', str(counts['REVIEW'])],
        ['Unknown controls', str(counts['UNKNOWN'])],
        ['Reference CVE candidates (not confirmed)', str(len(cves))]
    ], [398, 95])
    heading('02 / Remediation priorities')
    story.append(priority_chart(checks))
    paragraph('Priority is a ReconX workflow label, not CVSS severity or a measure of business risk.')
    heading('03 / Scope and inventory')
    targets = sorted({c['target'] for c in checks})
    paragraph('Audited targets: ' + clean(', '.join(targets) or 'None recorded'))
    for item in inventories:
        paragraph('Inventory: ' + clean(Path(item['source']).name) + ' | Hosts: ' + clean(item['total_hosts']) + ' | Open ports: ' + clean(item['open_ports']))
    paragraph('Open ports are inventory observations and do not prove vulnerabilities.')

    heading('04 / Security controls and remediation')
    if checks:
        rows = []
        for c in checks:
            rows.append([
                '<b>' + clean(c['id'], 80) + '</b>',
                clean(c['status'], 30) + '<br/>' + clean(c['priority'], 30),
                '<b>Target:</b> ' + clean(c['target'], 200) + '<br/>' +
                '<b>Evidence:</b> ' + clean(c['evidence']) + '<br/>' +
                '<b>Next step:</b> ' + clean(c['recommendation'], 400)
            ])
        table(['Check ID', 'Status / Priority', 'Evidence and remediation'], rows, [90, 95, 308])
    else:
        paragraph('No control checks were included.')

    heading('05 / Reference vulnerability intelligence')
    paragraph('NVD records are reference candidates only. Software identity, affected version, configuration and applicability require manual verification.')
    if cves:
        rows = []
        for c in cves:
            cvss = c['cvss']
            score = cvss.get('score')
            rows.append([
                '<b>' + clean(c['id'], 80) + '</b>',
                clean(score if score is not None else 'N/A') + '<br/>' + clean(cvss.get('severity', 'UNKNOWN')) + '<br/>CVSS ' + clean(cvss.get('version') or 'N/A'),
                '<b>CPE:</b> ' + clean(c['cpe'], 200) + '<br/>' + clean(c['description'], 400) + '<br/>' + clean(c['reference'], 200)
            ])
        table(['CVE ID', 'Published score', 'Reference and description'], rows, [96, 89, 308])
    else:
        paragraph('No reference CVE candidates were included.')

    heading('06 / Evidence and limitations')
    for item in sources:
        paragraph(clean(Path(item['file']).name) + ' | ' + clean(item.get('timestamp') or 'Source timestamp unavailable', 100))
    paragraph('Assessment covers only the supplied reports. TLS checks are not exhaustive; UNKNOWN and PRESENT statuses require validation. NVD lookups may be partial. Long evidence excerpts may be shortened in this PDF; retain the original JSON for full details.')

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(colors.HexColor('#D7E0E8'))
        canvas.line(45, 42, A4[0] - 45, 42)
        canvas.setFont('Helvetica', 8)
        canvas.setFillColor(SLATE)
        canvas.drawString(45, 28, 'ReconX | Local security assessment')
        canvas.drawRightString(A4[0] - 45, 28, f'Page {doc.page}')
        canvas.restoreState()

    doc = SimpleDocTemplate(str(output), pagesize=A4, leftMargin=45, rightMargin=45, topMargin=42, bottomMargin=55, title='ReconX Security Assessment Report', author='ReconX')
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    print(f'[+] PDF report generated: {output}')
