"""
PDF reports: summary page (with risk score), change / audit / zone matrix / rule usage / NAT
tables, comparison report, and assembly of the final PDF (report pages and vector graph
pages) with bookmarks.
"""

import functools
import html
import logging
import os

from pyfrc2g.analysis.audit import AUDIT_FIELDNAMES, SEVERITIES, count_by_severity
from pyfrc2g.analysis.changes import CHANGES_FIELDNAMES, count_changes
from pyfrc2g.model.nat import NAT_FIELDNAMES
from pyfrc2g.model.rules import interface_stats

SEVERITY_COLORS = {"CRITICAL": "#f8d7da", "HIGH": "#fde2c8", "MEDIUM": "#fff3cd", "LOW": "#e2e3e5"}
CHANGE_COLORS = {"ADDED": "#d4edda", "REMOVED": "#f8d7da", "MODIFIED": "#fff3cd"}


class RunReport:
    """Data produced for one firewall run, shared by the PDF, HTML and Excel outputs."""

    def __init__(self, gateway_name, gateway_type, source, generated_at, rules,
                 fingerprint="", source_fingerprint="", audit=None, changes=None, nat=None,
                 interfaces_filter=None, risk=None, matrix=None, hits=None, extra_meta=None,
                 hits_note=None, accepted=None, objects=None):
        self.gateway_name = gateway_name
        self.gateway_type = gateway_type
        self.source = source
        self.generated_at = generated_at
        self.rules = rules
        self.fingerprint = fingerprint
        self.source_fingerprint = source_fingerprint
        self.audit = audit or []
        self.accepted = accepted or []  # Findings accepted by an exception (reason, owner, expiry, who accepted it).
        self.objects = objects or []  # objects.analyse_objects() rows (unused / duplicate aliases).
        self.changes = changes  # None = no previous snapshot to compare with.
        self.nat = nat or []
        self.interfaces_filter = interfaces_filter
        self.risk = risk  # risk.compute() result.
        self.matrix = matrix  # matrix.build_matrix() result (None if not applicable).
        self.hits = hits or []  # hits.update_history() rows.
        self.hits_note = hits_note  # Why there are no hits rows (how to get them).
        self.extra_meta = list(extra_meta or [])

    def metadata(self):
        """Ordered (label, value) pairs describing the run."""
        meta = [
            ("Gateway", self.gateway_name),
            ("Type", self.gateway_type),
            ("Source", self.source),
            ("Generated", self.generated_at),
            ("Rules fingerprint (SHA-256)", self.fingerprint),
        ]
        if self.source_fingerprint:
            meta.append(("Backup file SHA-256", self.source_fingerprint))
        if self.interfaces_filter:
            meta.append(("Interfaces filter", ", ".join(self.interfaces_filter)))
        if self.risk:
            from pyfrc2g.analysis.risk import describe

            meta.append(("Risk score", describe(self.risk)))
        meta.extend(self.extra_meta)
        return meta


# ---------------------------------------------------------------------------
# ReportLab helpers
# ---------------------------------------------------------------------------

@functools.lru_cache(maxsize=None)
def _styles():
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet

    base = getSampleStyleSheet()
    return {
        "title": base["Title"],
        "h2": base["Heading2"],
        "body": base["BodyText"],
        "cell": ParagraphStyle("cell", parent=base["BodyText"], fontSize=CELL_FONT_SIZE, leading=9),
        "head": ParagraphStyle("head", parent=base["BodyText"], fontSize=7.5, leading=9,
                               fontName="Helvetica-Bold"),
    }


def _p(text, style):
    from reportlab.platypus import Paragraph

    return Paragraph(html.escape(str(text if text is not None else "")), style)


CELL_FONT_SIZE = 7.5
_CELL_PADDING = 12  # Default left + right cell padding (points).


def _cell(value, width, style):
    """
    Return a plain string when the text fits on one line, a wrapping Paragraph otherwise.

    Paragraph layout dominates the rendering time of large tables.
    """
    from reportlab.pdfbase.pdfmetrics import stringWidth

    text = str(value if value is not None else "")
    if "\n" not in text and stringWidth(text, "Helvetica", CELL_FONT_SIZE) <= width - _CELL_PADDING:
        return text
    return _p(text, style)


def _table(header, rows, col_widths, row_colors=None):
    """Build a table with wrapped cells and optional per-row background colors."""
    from reportlab.lib import colors
    from reportlab.platypus import Table, TableStyle

    st = _styles()
    data = [[_p(h, st["head"]) for h in header]]
    data += [[_cell(cell, width, st["cell"]) for cell, width in zip(row, col_widths)] for row in rows]
    table = Table(data, colWidths=col_widths, repeatRows=1)
    style = [
        ("FONT", (0, 1), (-1, -1), "Helvetica", CELL_FONT_SIZE, CELL_FONT_SIZE + 1.5),
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe3ea")),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9aa3af")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    for i, color in enumerate(row_colors or [], start=1):
        if color:
            style.append(("BACKGROUND", (0, i), (-1, i), colors.HexColor(color)))
    table.setStyle(TableStyle(style))
    return table


TABLE_CHUNK = 60


def _tables(header, rows, col_widths, row_colors=None):
    """
    Split a large table into several tables of TABLE_CHUNK rows, each repeating the header.

    ReportLab re-wraps the whole remaining table at every page split, which is quadratic
    for one big table.
    """
    rows = list(rows)
    colors_list = list(row_colors or [None] * len(rows))
    return [_table(header, rows[i:i + TABLE_CHUNK], col_widths, colors_list[i:i + TABLE_CHUNK])
            for i in range(0, max(len(rows), 1), TABLE_CHUNK)]


def _build_doc(path, story, title):
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.units import cm
    from reportlab.platypus import SimpleDocTemplate

    doc = SimpleDocTemplate(path, pagesize=landscape(A4), title=title,
                            leftMargin=1.2 * cm, rightMargin=1.2 * cm,
                            topMargin=1.2 * cm, bottomMargin=1.2 * cm)
    doc.build(story)
    return path


def _usable_width():
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.units import cm

    return landscape(A4)[0] - 2.4 * cm


# ---------------------------------------------------------------------------
# Report sections (each one written to its own PDF, merged later)
# ---------------------------------------------------------------------------

def write_summary_pdf(report, path, rows=None, interface=None):
    """Summary page: metadata, rules per interface/action, audit, changes and NAT counts."""
    from reportlab.platypus import Spacer

    st = _styles()
    rows = report.rules if rows is None else rows
    width = _usable_width()
    title = f"Flow matrix - {report.gateway_name}" + (f" - {interface}" if interface else "")
    story = [_p(title, st["title"])]

    story.append(_table(["Item", "Value"], report.metadata(), [width * 0.25, width * 0.75]))
    story.append(Spacer(1, 12))

    story.append(_p("Rules per interface", st["h2"]))
    stats = interface_stats(rows)
    stat_rows = [[iface, s["total"], s["pass"], s["block"], s["reject"], s["disabled"]]
                 for iface, s in stats.items()]
    totals = [sum(r[i] for r in stat_rows) for i in range(1, 6)]
    stat_rows.append(["TOTAL", *totals])
    story.append(_table(["Interface", "Rules", "Pass", "Block", "Reject", "Disabled"], stat_rows,
                        [width * 0.4] + [width * 0.12] * 5))

    if interface is None and report.risk and report.risk.get("by_interface"):
        story.append(Spacer(1, 12))
        story.append(_p("Risk score per interface (0-100)", st["h2"]))
        items = list(report.risk["by_interface"].items())
        story.append(_table(["Interface", "Score"], items, [width * 0.4, width * 0.15]))

    if interface is None:
        story.append(Spacer(1, 12))
        story.append(_p("Audit findings", st["h2"]))
        counts = count_by_severity(report.audit)
        story.append(_table(SEVERITIES, [[counts[s] for s in SEVERITIES]],
                            [width / len(SEVERITIES)] * len(SEVERITIES)))
        if report.accepted:
            story.append(_p(f"{len(report.accepted)} finding(s) accepted (justified risks, left out of the "
                            "findings above and of the risk score): see the Accepted risks section.", st["body"]))
        story.append(Spacer(1, 12))
        story.append(_p("Changes since previous run", st["h2"]))
        if report.changes is None:
            story.append(_p("First run: no previous snapshot to compare with.", st["body"]))
        else:
            counts = count_changes(report.changes)
            story.append(_table(["Added", "Modified", "Removed"],
                                [[counts["ADDED"], counts["MODIFIED"], counts["REMOVED"]]],
                                [width / 3] * 3))
        story.append(Spacer(1, 12))
        story.append(_p(f"NAT rules: {len(report.nat)}", st["body"]))

    return _build_doc(path, story, title)


def _section_pdf(path, title, fieldnames, rows, widths, color_field=None, colors_map=None,
                 empty_text="Nothing to report."):
    st = _styles()
    story = [_p(title, st["title"])]
    if not rows:
        story.append(_p(empty_text, st["body"]))
    else:
        width = _usable_width()
        story.extend(_tables(
            fieldnames, [[row.get(f, "") for f in fieldnames] for row in rows],
            [width * w for w in widths],
            row_colors=[colors_map.get(row.get(color_field)) for row in rows] if color_field else None,
        ))
    return _build_doc(path, story, title)


def write_changes_pdf(report, path):
    """Write the changes section; return None on the first run (no previous snapshot)."""
    if report.changes is None:
        return None
    return _section_pdf(path, "Changes since previous run", CHANGES_FIELDNAMES, report.changes,
                        [0.08, 0.17, 0.06, 0.12, 0.32, 0.25], "CHANGE", CHANGE_COLORS,
                        empty_text="No rule added, modified or removed.")


def write_audit_pdf(report, path):
    return _section_pdf(path, "Audit findings", AUDIT_FIELDNAMES, report.audit,
                        [0.07, 0.16, 0.11, 0.055, 0.075, 0.27, 0.26], "SEVERITY", SEVERITY_COLORS,
                        empty_text="No finding.")


def write_accepted_pdf(report, path):
    from pyfrc2g.analysis.exceptions import ACCEPTED_FIELDNAMES

    if not report.accepted:
        return None
    return _section_pdf(path, "Accepted risks (left out of the audit findings and of the risk score)",
                        ACCEPTED_FIELDNAMES, report.accepted,
                        [0.05, 0.08, 0.07, 0.035, 0.045, 0.11, 0.11, 0.12, 0.07, 0.06, 0.06, 0.06, 0.07, 0.06],
                        "SEVERITY", SEVERITY_COLORS)


RULE_LIST_FIELDNAMES = ["RULE ORDER", "RULE ID", "ACTION", "PROTOCOL", "SOURCE", "DESTINATION", "PORT", "COMMENT",
                        "DISABLED"]


def write_rule_list_pdf(report, path, rows=None, interface=None):
    """
    Text table of the rules, in the firewall's own order and numbering (searchable, copyable), one block per
    interface; the graphs that follow show the same numbers ("Rule #n").
    """
    from reportlab.platypus import Spacer

    from pyfrc2g.model.rules import interface_of, native_id

    rows = report.rules if rows is None else rows
    if not rows:
        return None
    st = _styles()
    width = _usable_width()
    groups = {}
    for row in rows:
        groups.setdefault(interface_of(row), []).append(row)
    title = "Rule list" + (f" - {interface}" if interface else "")
    story = [_p(title, st["title"]),
             _p("# is the position of the rule in the firewall's list (per interface, or one list for FortiGate; "
                "see --rule-numbering); ID is the identifier the firewall shows for it. Automatic rules generated "
                "by the firewall are not numbered.", st["body"])]
    for iface, group in groups.items():
        story.append(Spacer(1, 10))
        story.append(_p(f"{iface} ({len(group)} rule(s))", st["h2"]))
        story.extend(_tables(
            ["#", "ID", "ACTION", "PROTOCOL", "SOURCE", "DESTINATION", "PORT", "COMMENT", "DISABLED"],
            [[r.get("RULE ORDER") or "auto", native_id(r)] + [r.get(f, "") for f in RULE_LIST_FIELDNAMES[2:]]
             for r in group],
            [width * w for w in [0.04, 0.11, 0.06, 0.09, 0.17, 0.17, 0.09, 0.2, 0.07]],
            row_colors=[("#e2e3e5" if r.get("DISABLED") == "True" else None) for r in group]))
    return _build_doc(path, story, title)


def write_nat_pdf(report, path):
    if not report.nat:
        return None
    return _section_pdf(path, "NAT rules", NAT_FIELDNAMES, report.nat,
                        [0.085, 0.08, 0.075, 0.085, 0.065, 0.095, 0.095, 0.1, 0.065, 0.11, 0.07, 0.075],
                        "DISABLED", {"True": "#e2e3e5"})


def write_hits_pdf(report, path):
    from pyfrc2g.analysis.hits import HITS_FIELDNAMES

    if not report.hits:
        return None
    colors_map = {"UNUSED": "#f8d7da", "STALE": "#fff3cd", "DISABLED": "#e2e3e5"}
    return _section_pdf(path, "Rule usage (hit counters)", HITS_FIELDNAMES, report.hits,
                        [0.1, 0.06, 0.08, 0.24, 0.07, 0.07, 0.06, 0.085, 0.09, 0.085, 0.06],
                        "STATUS", colors_map)


def write_matrix_pdf(report, path):
    """Zone matrix: one row per source zone, one column per destination zone."""
    from reportlab.lib import colors
    from reportlab.platypus import Spacer, Table, TableStyle

    from pyfrc2g.analysis.matrix import STATUS_COLORS

    matrix = report.matrix
    if not matrix or not matrix["sources"]:
        return None
    st = _styles()
    width = _usable_width()
    destinations = matrix["destinations"]
    first = width * 0.14
    # A wide matrix (hundreds of zones) cannot fit on a page: split the destination columns in
    # blocks, each block repeating the source column.
    per_block = 10
    tables = []
    for start in range(0, max(1, len(destinations)), per_block):
        block = destinations[start:start + per_block]
        header = [_p("From / To", st["head"])] + [_p(d, st["head"]) for d in block]
        data, style = [header], [
            ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9aa3af")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe3ea")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#dfe3ea")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ]
        for r, source in enumerate(matrix["sources"], start=1):
            line = [_p(source, st["head"])]
            for c, dest in enumerate(block, start=1):
                status, detail = matrix["cells"].get((source, dest), ("", ""))
                text = status if status in ("-", "ALLOWED", "BLOCKED") else f"{status}: {detail}"
                line.append(_p(text[:220], st["cell"]))
                if status in STATUS_COLORS:
                    style.append(("BACKGROUND", (c, r), (c, r), colors.HexColor(STATUS_COLORS[status])))
            data.append(line)
        other = (width - first) / len(block)
        table = Table(data, colWidths=[first] + [other] * len(block), repeatRows=1)
        table.setStyle(TableStyle(style))
        tables.extend([table, Spacer(1, 10)])
    story = [_p("Zone matrix (IPv4)", st["title"]), *tables, Spacer(1, 8),
             _p("ALLOWED: all traffic allowed by one rule; PARTIAL: only some hosts or services "
                "(rule numbers and services listed, '?' = alias or interface not fully resolved); "
                "BLOCKED: no pass rule; '-': same zone.", st["body"])]
    return _build_doc(path, story, "Zone matrix")


def write_compare_pdf(path, name_a, name_b, differences, meta):
    from pyfrc2g.analysis.compare import COMPARE_FIELDNAMES, DIFF_COLORS

    st = _styles()
    width = _usable_width()
    title = f"Comparison {name_a} (A) vs {name_b} (B)"
    story = [_p(title, st["title"]), _table(["Item", "Value"], meta, [width * 0.2, width * 0.8])]
    from reportlab.platypus import Spacer

    story.append(Spacer(1, 12))
    if not differences:
        story.append(_p("No difference.", st["body"]))
    else:
        widths = [0.09, 0.06, 0.12, 0.06, 0.11, 0.3, 0.26]
        story.extend(_tables(COMPARE_FIELDNAMES,
                            [[d.get(f, "") for f in COMPARE_FIELDNAMES] for d in differences],
                            [width * w for w in widths],
                            row_colors=[DIFF_COLORS.get(d["DIFFERENCE"]) for d in differences]))
    return _build_doc(path, story, title)


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def png_to_pdf(png_path, pdf_path):
    """Raster fallback: place a PNG on an A4 page, scaled to fit."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen import canvas

    img = ImageReader(png_path)
    img_w, img_h = img.getSize()
    page_w, page_h = A4 if img_h >= img_w else (A4[1], A4[0])
    scale = min(page_w / img_w, page_h / img_h)
    c = canvas.Canvas(pdf_path, pagesize=(page_w, page_h))
    c.drawImage(img, (page_w - img_w * scale) / 2, (page_h - img_h * scale) / 2,
                width=img_w * scale, height=img_h * scale)
    c.showPage()
    c.save()
    return pdf_path


TOC_ROWS = 28  # Entries per table-of-contents page (landscape A4).
TOC_MAX = 400


def _toc_pdf(path, entries, title):
    """Table-of-contents pages: [(label, page number)] -> PDF; returns the (page, y, label index) link boxes."""
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.units import cm
    from reportlab.pdfgen import canvas

    page_w, page_h = landscape(A4)
    c = canvas.Canvas(path, pagesize=(page_w, page_h))
    boxes, line_h, top = [], 0.55 * cm, page_h - 3 * cm
    for start in range(0, len(entries), TOC_ROWS):
        c.setFont("Helvetica-Bold", 16)
        c.drawString(1.5 * cm, page_h - 1.8 * cm, f"Contents - {title}"[:110])
        c.setFont("Helvetica", 10)
        for line, (label, page) in enumerate(entries[start:start + TOC_ROWS]):
            y = top - line * line_h
            c.setFillColorRGB(0.1, 0.25, 0.6)
            c.drawString(1.8 * cm, y, label[:100])
            c.setFillColorRGB(0, 0, 0)
            c.drawRightString(page_w - 1.8 * cm, y, str(page))
            boxes.append((start // TOC_ROWS, (1.5 * cm, y - 0.15 * cm, page_w - 1.5 * cm, y + line_h - 0.2 * cm)))
        c.showPage()
    c.save()
    return boxes


def assemble_pdf(output_path, parts, title, toc=True):
    """
    Merge PDF parts into output_path with one bookmark per part and, in front, a clickable table of contents
    (with the page numbers).

    parts is a list of (bookmark title, pdf path); missing or None paths are skipped.
    Return None if no page was written.
    """
    from pypdf import PdfReader, PdfWriter
    from pypdf.annotations import Link

    writer = PdfWriter()
    starts = []  # (bookmark, first page index, without the table of contents)
    for bookmark, path in parts:
        if not path or not os.path.isfile(path):
            continue
        start = len(writer.pages)
        for page in PdfReader(path).pages:
            writer.add_page(page)
        if len(writer.pages) > start:
            starts.append((bookmark, start))
    if not writer.pages:
        logging.warning(f"No page to write in {output_path}")
        return None

    shift = 0
    if toc and len(starts) > 2:
        entries = _toc_entries(starts, len(writer.pages))[:TOC_MAX]
        toc_path = output_path + ".toc.tmp"
        try:
            n_toc = -(-len(entries) // TOC_ROWS)
            shown = [(label, page + n_toc) for label, page in entries]
            boxes = _toc_pdf(toc_path, shown, title)
            front = PdfWriter()
            for page in PdfReader(toc_path).pages:
                front.add_page(page)
            for page in writer.pages:
                front.add_page(page)
            for (toc_page, rect), (_, page) in zip(boxes, shown):
                front.add_annotation(page_number=toc_page, annotation=Link(rect=rect, target_page_index=page - 1))
            writer, shift = front, n_toc
        finally:
            if os.path.exists(toc_path):
                os.remove(toc_path)
    for bookmark, start in starts:
        writer.add_outline_item(bookmark, start + shift)
    writer.add_metadata({"/Title": title, "/Creator": "PyFRC2G"})
    with open(output_path, "wb") as f:
        writer.write(f)
    return output_path


def _toc_entries(starts, total):
    """[(label, 1-based page)]: bookmarks that repeat (one per graph page) are listed once with the page range."""
    entries, i = [], 0
    while i < len(starts):
        label, start = starts[i]
        j = i
        while j + 1 < len(starts) and starts[j + 1][0] == label:
            j += 1
        end = (starts[j + 1][1] if j + 1 < len(starts) else total)
        text = label if j == i and end - start <= 1 else f"{label} ({end - start} page(s))"
        entries.append((text, start + 1))
        i = j + 1
    return entries
