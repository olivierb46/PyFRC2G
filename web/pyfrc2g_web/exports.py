"""
Multi-firewall export (dashboard filters): an Excel workbook (summary, findings, accepted
risks, changes) or a PDF summary for management reviews.

items: [{"gateway": gateway record with site / owner / tags, "data": latest analysis data or None}].

Three audiences: "technical" (everything: findings, changes, cleanup candidates, remediation), "management" (figures
and the most frequent findings, no rule detail) and "auditor" (compliance by framework, accepted risks with their
approvals, changes and the follow-up of the fixes). The management PDF is the executive report (executive.py).
"""

import io
from datetime import datetime
from xml.sax.saxutils import escape

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SUMMARY_HEADER = ["Firewall", "Type", "Source", "Site", "Owner", "Tags", "Last analysis", "Risk score", "Level",
                  "Rules", "Critical", "High", "Medium", "Low", "Accepted risks", "Changes"]
FINDING_HEADER = ["Firewall", "Site", "Severity", "Check", "Interface", "Rule order", "Rule", "Detail"]
ACCEPTED_HEADER = ["Firewall", "Site", "Severity", "Check", "Rule", "Reason", "Owner", "Expires",
                   "Proposed by", "Accepted by", "Accepted on", "Scope"]
CHANGE_HEADER = ["Firewall", "Site", "Change", "Interface", "Rule order", "Rule", "Detail"]
AUDIENCES = (
    ("technical", "Technical team", "Every firewall and finding, rule changes, cleanup candidates, remediation."),
    ("management", "Management", "Scores, most frequent findings and follow-up: no rule detail."),
    ("auditor", "Auditor", "Compliance by framework, accepted risks and approvals, changes, remediation."),
)
AUDIENCE_KEYS = tuple(k for k, _, _ in AUDIENCES)
COMPLIANCE_HEADER = ["Framework", "Control", "Title", "Type", "Status", "Firewalls failing"]
REMEDIATION_HEADER = ["Firewall", "Check", "Severity", "Assigned to", "Due", "Status", "Opened", "Fixed", "Summary"]
CLEANUP_HEADER = ["Firewall", "Site", "Rules", "Dead rules", "Duplicates", "Disabled", "Expired temporary",
                  "Objects to tidy"]
MANAGEMENT_HEADER = ["Firewall", "Site", "Owner", "Last analysis", "Risk score", "Level", "Critical", "High",
                     "Accepted risks"]
FREQUENT_HEADER = ["Severity", "Check", "Findings", "Firewalls"]
LEVEL_COLORS = {"CRITICAL": "C0392B", "HIGH": "E67E22", "MODERATE": "F1C40F", "LOW": "27AE60"}


def _summary_row(item):
    gw, data = item["gateway"], item["data"] or {}
    severities = data.get("severities") or {}
    changes = data.get("changes")
    return [gw["name"], gw.get("gateway_type") or "", "API" if gw.get("kind") == "api" else "file",
            gw.get("site") or "", gw.get("owner") or "", ", ".join(gw.get("tags") or []), gw.get("updated") or "",
            gw.get("score"), gw.get("level") or "", gw.get("rules") or 0,
            *(severities.get(s, 0) for s in SEVERITIES), len(data.get("accepted") or []),
            len(changes) if changes is not None else None]


def _findings(items):
    rows = []
    for item in items:
        gw = item["gateway"]
        for f in (item["data"] or {}).get("audit") or []:
            rows.append([gw["name"], gw.get("site") or "", f.get("SEVERITY"), f.get("CHECK"), f.get("GATEWAY"),
                         f.get("RULE ORDER"), f.get("RULE"), f.get("DETAIL")])
    return rows


def _accepted(items):
    rows = []
    for item in items:
        gw = item["gateway"]
        for f in (item["data"] or {}).get("accepted") or []:
            rows.append([gw["name"], gw.get("site") or "", f.get("SEVERITY"), f.get("CHECK"), f.get("RULE"),
                         f.get("REASON"), f.get("OWNER"), f.get("EXPIRES") or "never", f.get("PROPOSED BY"),
                         f.get("ACCEPTED BY"), f.get("ACCEPTED ON"), f.get("SCOPE")])
    return rows


def _changes(items):
    rows = []
    for item in items:
        gw = item["gateway"]
        for c in (item["data"] or {}).get("changes") or []:
            rows.append([gw["name"], gw.get("site") or "", c.get("CHANGE"), c.get("GATEWAY"), c.get("RULE ORDER"),
                         c.get("RULE"), c.get("DETAIL")])
    return rows


def _compliance_rows(extra):
    rows = []
    for framework in (extra or {}).get("compliance") or []:
        for c in framework["controls"]:
            rows.append([framework["name"], c["id"], c["title"], "manual" if c["manual"] else "automatic",
                         str(c.get("status") or "").replace("_", " "), ", ".join(c.get("failing") or [])])
    return rows


def _remediation_rows(extra):
    return [[i["gateway"], i["check_name"], i.get("severity") or "", i.get("assignee") or "", i.get("due") or "",
             i["status"].replace("_", " "), (i.get("created") or "")[:10], (i.get("fixed") or "")[:10],
             i.get("summary") or ""] for i in (extra or {}).get("remediation") or []]


def _cleanup_rows(extra):
    return [[r["name"], r["site"], r["rules"], r["dead"], r["duplicates"], r["disabled"], r["expired"], r["objects"]]
            for r in ((extra or {}).get("cleanup") or {}).get("rows") or []]


def _management_rows(items):
    return [[r[0], r[3], r[4], r[6], r[7], r[8], r[10], r[11], r[14]] for r in (_summary_row(i) for i in items)]


def _frequent(items):
    """The findings grouped by severity and check: [severity, check, occurrences, firewalls], worst first."""
    groups = {}
    for item in items:
        for f in (item["data"] or {}).get("audit") or []:
            entry = groups.setdefault((f.get("SEVERITY"), f.get("CHECK")), [0, set()])
            entry[0] += 1
            entry[1].add(item["gateway"]["name"])
    rank = {s: n for n, s in enumerate(SEVERITIES)}
    ordered = sorted(groups.items(), key=lambda kv: (rank.get(kv[0][0], 9), -kv[1][0]))
    return [[sev, check, count, len(names)] for (sev, check), (count, names) in ordered[:25]]


def _overview(items, extra):
    analysed = [i for i in items if i["data"]]
    scores = [i["gateway"]["score"] for i in analysed if i["gateway"].get("score") is not None]
    totals = {s: sum((i["data"].get("severities") or {}).get(s, 0) for i in analysed) for s in SEVERITIES}
    tracked = (extra or {}).get("remediation") or []
    active = [i for i in tracked if i["status"] in ("open", "in_progress", "reopened")]
    late = [i for i in active if i.get("due") and i["due"] < datetime.now().strftime("%Y-%m-%d")]
    rows = [["Firewalls", len(items)], ["Analysed", len(analysed)],
            ["Average risk score", round(sum(scores) / len(scores)) if scores else "-"],
            ["Worst risk score", max(scores) if scores else "-"]]
    rows += [[f"{s.capitalize()} findings", totals[s]] for s in SEVERITIES]
    rows += [["Accepted risks", sum(len(i["data"].get("accepted") or []) for i in analysed)],
             ["Findings being fixed", len(active)], ["Fixes overdue", len(late)],
             ["Fixes done", sum(1 for i in tracked if i["status"] == "fixed")]]
    return rows


def sheets(audience, items, extra=None):
    """[(title, header, rows)] of the workbook of an audience."""
    summary = ("Summary", SUMMARY_HEADER, [_summary_row(i) for i in items])
    changes = ("Changes", CHANGE_HEADER, _changes(items))
    accepted = ("Accepted risks", ACCEPTED_HEADER, _accepted(items))
    if audience == "management":
        return [("Overview", ["Indicator", "Value"], _overview(items, extra)),
                ("Firewalls", MANAGEMENT_HEADER, _management_rows(items)),
                ("Frequent findings", FREQUENT_HEADER, _frequent(items))]
    if audience == "auditor":
        return [summary, ("Compliance", COMPLIANCE_HEADER, _compliance_rows(extra)), accepted, changes,
                ("Remediation", REMEDIATION_HEADER, _remediation_rows(extra))]
    result = [summary, ("Findings", FINDING_HEADER, _findings(items)), accepted, changes]
    if extra:
        result += [("Cleanup", CLEANUP_HEADER, _cleanup_rows(extra)),
                   ("Remediation", REMEDIATION_HEADER, _remediation_rows(extra))]
    return result


def _xlsx(items, scope, audience="technical", extra=None):
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill
    from openpyxl.utils import get_column_letter

    workbook = Workbook()
    for number, (title, header, rows) in enumerate(sheets(audience, items, extra)):
        ws = workbook.active if number == 0 else workbook.create_sheet()
        ws.title = title
        ws.append(header)
        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill("solid", fgColor="2F6FED")
        for row in rows:
            ws.append(row)
            for cell in ws[ws.max_row]:
                if isinstance(cell.value, str):  # Never a formula: values come from firewall configurations.
                    cell.data_type = "s"
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
        for index, name in enumerate(header, 1):
            longest = max([len(str(name))] + [len(str(r[index - 1] or "")) for r in rows[:200]])
            ws.column_dimensions[get_column_letter(index)].width = min(60, max(10, longest + 2))
            if name in ("Rule", "Detail", "Reason", "Summary", "Title", "Firewalls failing"):
                for cell in ws[get_column_letter(index)][1:]:
                    cell.alignment = Alignment(wrap_text=True, vertical="top")
        if "Level" in header:
            level_column = header.index("Level") + 1
            for row in ws.iter_rows(min_row=2):
                color = LEVEL_COLORS.get(row[level_column - 1].value)
                if color:
                    row[level_column - 1].fill = PatternFill("solid", fgColor=color)
    workbook.worksheets[0].sheet_properties.tabColor = "2F6FED"
    workbook.properties.title = f"PyFRC2G report ({audience}): {scope}"
    out = io.BytesIO()
    workbook.save(out)
    return out.getvalue(), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"


def _auditor_story(items, extra, styles, table, mm):
    """The sections of the audit PDF: compliance by framework, accepted risks, changes, remediation."""
    from reportlab.platypus import Paragraph, Spacer

    story = []
    for framework in (extra or {}).get("compliance") or []:
        rows = [[c["id"], c["title"], "manual" if c["manual"] else "auto", str(c.get("status") or "").replace("_", " "),
                 ", ".join(c.get("failing") or [])] for c in framework["controls"]]
        score = framework.get("score")
        title = framework["name"] + (f": {score}% of the automatic controls met" if score is not None else "")
        story += [Spacer(1, 5 * mm), Paragraph(escape(title), styles["Heading2"]),
                  table(["Control", "Title", "Type", "Status", "Firewalls failing"], rows[:80], [22, 110, 16, 28, 90])]
    accepted = _accepted(items)
    story += [Spacer(1, 5 * mm), Paragraph(f"Accepted risks ({len(accepted)})", styles["Heading2"])]
    story.append(table(ACCEPTED_HEADER[:1] + ACCEPTED_HEADER[2:], [r[:1] + r[2:] for r in accepted[:60]],
                       [28, 16, 28, 40, 45, 20, 18, 20, 20, 20, 22])
                 if accepted else Paragraph("None.", styles["Normal"]))
    changes = _changes(items)
    more = ", first 60 shown" if len(changes) > 60 else ""
    story += [Spacer(1, 5 * mm), Paragraph(f"Rule changes ({len(changes)}{more})", styles["Heading2"])]
    story.append(table(CHANGE_HEADER[:1] + CHANGE_HEADER[2:], [r[:1] + r[2:] for r in changes[:60]],
                       [34, 22, 28, 12, 90, 80]) if changes else Paragraph("None.", styles["Normal"]))
    tracked = _remediation_rows(extra)
    story += [Spacer(1, 5 * mm), Paragraph(f"Follow-up of the fixes ({len(tracked)})", styles["Heading2"])]
    story.append(table(REMEDIATION_HEADER, tracked[:60], [30, 30, 16, 22, 18, 20, 18, 18, 90])
                 if tracked else Paragraph("None.", styles["Normal"]))
    return story


def _pdf(items, scope, branding=None, audience="technical", extra=None):
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    cell = styles["BodyText"].clone("cell", fontSize=7.5, leading=9)
    head = styles["BodyText"].clone("head", fontSize=7.5, leading=9, textColor=colors.white, fontName="Helvetica-Bold")

    def table(header, rows, widths, level_column=None):
        data = [[Paragraph(escape(h), head) for h in header]]
        data += [[Paragraph(escape(("" if v is None else str(v))[:400]), cell) for v in row] for row in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        style = [("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2F6FED")),
                 ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CCCCCC")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FB")])]
        if level_column is not None:
            for i, row in enumerate(rows, 1):
                color = LEVEL_COLORS.get(row[level_column])
                if color:
                    style.append(("BACKGROUND", (level_column, i), (level_column, i), colors.HexColor("#" + color)))
        t.setStyle(TableStyle(style))
        return t

    analysed = [i for i in items if i["data"]]
    scores = [i["gateway"]["score"] for i in analysed if i["gateway"].get("score") is not None]
    totals = {s: sum((i["data"].get("severities") or {}).get(s, 0) for i in analysed) for s in SEVERITIES}
    from pyfrc2g_web import branding as brand

    heading = "Firewall rules: " + ("audit evidence" if audience == "auditor" else "security review")
    story = brand.flowables(branding, styles, mm) + [Paragraph(heading, styles["Title"]),
             Paragraph(escape(f"Scope: {scope} · generated {datetime.now():%Y-%m-%d %H:%M} by PyFRC2G"),
                       styles["Normal"]), Spacer(1, 4 * mm),
             Paragraph(escape(f"{len(items)} firewall(s), {len(analysed)} analysed · average risk score "
                              f"{round(sum(scores) / len(scores)) if scores else '-'} · "
                              + " · ".join(f"{totals[s]} {s.lower()}" for s in SEVERITIES) + " finding(s)"),
                       styles["Normal"]), Spacer(1, 4 * mm)]
    summary = [[r[0], r[1], r[3], r[4], r[6], r[7], r[8], r[9], r[10], r[11], r[14]]
               for r in (_summary_row(i) for i in items)]
    story += [Paragraph("Firewalls", styles["Heading2"]),
              table(["Firewall", "Type", "Site", "Owner", "Last analysis", "Score", "Level", "Rules", "Critical",
                     "High", "Accepted"], summary, [38, 20, 28, 28, 32, 14, 20, 14, 16, 14, 18], level_column=6)]
    if audience == "auditor":
        story += _auditor_story(items, extra, styles, table, mm)
    else:
        serious = [r for r in _findings(items) if r[2] in ("CRITICAL", "HIGH")]
        story += [Spacer(1, 5 * mm), Paragraph(f"Critical and high findings ({len(serious)}"
                                               + (", first 60 shown" if len(serious) > 60 else "") + ")",
                                               styles["Heading2"])]
        story.append(table(FINDING_HEADER[:1] + FINDING_HEADER[2:], [r[:1] + r[2:] for r in serious[:60]],
                           [34, 18, 36, 28, 12, 70, 70]) if serious else Paragraph("None.", styles["Normal"]))
        accepted = _accepted(items)
        if accepted:
            story += [Spacer(1, 5 * mm), Paragraph(f"Accepted risks ({len(accepted)})", styles["Heading2"]),
                      table(ACCEPTED_HEADER[:1] + ACCEPTED_HEADER[2:], [r[:1] + r[2:] for r in accepted[:60]],
                            [28, 16, 28, 40, 45, 20, 18, 20, 20, 20, 22])]
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=landscape(A4), leftMargin=10 * mm, rightMargin=10 * mm, topMargin=10 * mm,
                      bottomMargin=10 * mm, title=f"PyFRC2G report: {scope}").build(story)
    return out.getvalue(), "application/pdf"


def collect(db, gateways):
    """Return the export items for these gateways: latest analysis with the accepted risks applied."""
    from pyfrc2g_web import exceptions as accepted

    exceptions = db.exceptions()
    items = []
    for gw in gateways:
        analyses = db.analyses(gw["id"])
        data = accepted.apply(db.analysis(analyses[0]["id"])["data"], exceptions, gw["name"]) if analyses else None
        items.append({"gateway": gw, "data": data})
    return items


def extras(db, items, audience):
    """What the workbook / PDF of an audience adds to the analyses: compliance, remediation, cleanup candidates."""
    from pyfrc2g_web import cleanup, compliance

    names = {i["gateway"]["name"] for i in items}
    found = {"remediation": [r for r in db.remediations() if r["gateway"] in names]}
    if audience == "auditor":
        found["compliance"] = [r for r in compliance.evaluate_all(items, compliance.catalogue(db.settings()),
                                                                   db.attestations()) if r["analysed"]]
    if audience == "technical":
        found["cleanup"] = cleanup.fleet(items, {n: db.rule_notes(n) for n in names})
    return found


def build(fmt, items, scope, branding=None, audience="technical", extra=None):
    """Return (content bytes, MIME type) of the export; fmt is 'xlsx' or 'pdf' (the PDF carries the branding).
    `audience` is one of AUDIENCE_KEYS; `extra` comes from extras(). The management PDF is the executive report
    (executive.to_pdf), not built here."""
    if audience not in AUDIENCE_KEYS:
        audience = "technical"
    return _xlsx(items, scope, audience, extra) if fmt == "xlsx" else _pdf(items, scope, branding, audience, extra)
