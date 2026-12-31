"""
Executive report: one page for a manager (also printable and as a PDF) built from what the application already
holds, for the firewalls the user may see: score and trend, figures per environment and per site, the most
exposed firewalls, accepted risks by expiry, remediation, rule changes waiting for validation, temporary rules and
the compliance with the frameworks. Nothing here is computed again from the firewalls: it only reads the stored
analyses and the follow-up tables.
"""

import io
from datetime import date, datetime
from xml.sax.saxutils import escape

TOP = 5
BUCKETS = (("30 days or less", 30), ("31 to 60 days", 60), ("61 to 90 days", 90), ("more than 90 days", None))


def _group(rows, key):
    groups = {}
    for row in rows:
        groups.setdefault(row[key] or "not set", []).append(row)
    out = []
    for name, members in sorted(groups.items(), key=lambda kv: (kv[0] == "not set", kv[0])):
        scores = [m["score"] for m in members if m["score"] is not None]
        out.append({"name": name, "firewalls": len(members),
                    "average": round(sum(scores) / len(scores)) if scores else None,
                    "worst": max(scores) if scores else None,
                    "critical": sum(m["critical"] for m in members), "high": sum(m["high"] for m in members),
                    "findings": sum(m["findings"] for m in members), "accepted": sum(m["accepted"] for m in members)})
    return out


def trend(db, gateways, points=40):
    """Average risk score of the firewalls over time: [{"date", "score"}], each firewall counting from its first
    analysis and carrying its last score forward."""
    series = {}
    for gw in gateways:
        series[gw["name"]] = [(p["created"][:10], p["score"]) for p in db.trend(gw["id"], 200)
                              if p.get("score") is not None]
    days = sorted({d for s in series.values() for d, _ in s})
    result = []
    for day in days:
        values = []
        for s in series.values():
            known = [score for d, score in s if d <= day]
            if known:
                values.append(known[-1])
        result.append({"date": day, "score": round(sum(values) / len(values))})
    return result[-points:]


def _expiry(exceptions, names, include_global, today):
    """Accepted risks of the firewalls shown: counts, expiry buckets, next expirations."""
    mine = [e for e in exceptions if (e.get("gateway") in names) or (not e.get("gateway") and include_global)]
    today_text = today.isoformat()
    approved = [e for e in mine if e["status"] == "approved"]
    active = [e for e in approved if not e.get("expires") or e["expires"] >= today_text]
    expired = [e for e in approved if e.get("expires") and e["expires"] < today_text]
    buckets = {label: 0 for label, _ in BUCKETS}
    never = 0
    upcoming = []
    for e in active:
        if not e.get("expires"):
            never += 1
            continue
        left = (date.fromisoformat(e["expires"]) - today).days
        for label, limit in BUCKETS:
            if limit is None or left <= limit:
                buckets[label] += 1
                break
        upcoming.append({"check": e["check_name"], "gateway": e.get("gateway") or "all firewalls",
                         "owner": e.get("owner") or "", "expires": e["expires"], "days": left})
    upcoming.sort(key=lambda u: u["days"])
    return {"active": len(active), "pending": sum(1 for e in mine if e["status"] == "pending"),
            "expired": len(expired), "never": never, "buckets": buckets, "next": upcoming[:TOP]}


def build(db, gateways, include_global_exceptions=True, today=None):
    """Return the figures of the executive report for these gateways (labelled, see access.labelled_gateways)."""
    from pyfrc2g_web.services import change_review, dashboard_export, remediation, rule_ownership
    from pyfrc2g_web.services import compliance as compliance_module

    today = today or date.today()
    names = {gw["name"] for gw in gateways}
    items = dashboard_export.collect(db, gateways)
    rows = []
    for item in items:
        gw, data = item["gateway"], item["data"]
        if not data:
            continue
        severities = data.get("severities") or {}
        risk = data.get("risk") or {}
        rows.append({"name": gw["name"], "environment": gw.get("environment") or "", "site": gw.get("site") or "",
                     "score": risk.get("score"), "level": risk.get("level") or "",
                     "critical": severities.get("CRITICAL", 0), "high": severities.get("HIGH", 0),
                     "findings": len(data.get("audit") or []), "rules": len(data.get("rules") or []),
                     "accepted": len(data.get("accepted") or [])})
    scores = [r["score"] for r in rows if r["score"] is not None]
    history = trend(db, gateways)
    kpis = {"firewalls": len(gateways), "analysed": len(rows),
            "average": round(sum(scores) / len(scores)) if scores else None,
            "worst": max(rows, key=lambda r: r["score"] if r["score"] is not None else -1)["name"] if scores else "",
            "critical": sum(r["critical"] for r in rows), "high": sum(r["high"] for r in rows),
            "findings": sum(r["findings"] for r in rows), "rules": sum(r["rules"] for r in rows),
            "accepted": sum(r["accepted"] for r in rows),
            "delta": history[-1]["score"] - history[0]["score"] if len(history) > 1 else None,
            "since": history[0]["date"] if history else ""}
    top = sorted((r for r in rows if r["score"] is not None), key=lambda r: -r["score"])[:TOP]
    tracked = db.remediations(names)
    stats = remediation.stats(tracked, today)
    overdue = [{"gateway": i["gateway"], "check": i["check_name"], "assignee": i["assignee"] or "unassigned",
                "due": i["due"], "severity": i["severity"]}
               for i in tracked if remediation.is_overdue(i, today)]
    overdue.sort(key=lambda i: i["due"])
    reviews = db.change_reviews(None, names)
    pending = [r for r in reviews if r["status"] == "pending"]
    ages = [a for a in (change_review.age_days(r, today) for r in pending) if a is not None]
    months = int(db.settings().get("review_months") or 0)
    temporary = {"expired": 0, "soon": 0, "rules_to_review": 0}
    for item in items:
        if not item["data"]:
            continue
        reviewed = rule_ownership.rows(item["data"], db.rule_notes(item["gateway"]["name"]), months, today)
        counted = rule_ownership.counts(reviewed)
        temporary["expired"] += counted["temp_expired"]
        temporary["soon"] += sum(1 for r in reviewed if r["temp"] == "soon")
        temporary["rules_to_review"] += counted["never"] + counted["overdue"]
    compliance = [{"name": r["name"], "score": r["score"], "assessed": r["coverage"]["percent"],
                   "to_attest": r["coverage"]["to_attest"]}
                  for r in compliance_module.evaluate_all(items, compliance_module.catalogue(db.settings()),
                                                          db.attestations(), today) if r["analysed"]]
    return {"generated": datetime.now().strftime("%Y-%m-%d %H:%M"), "today": today.isoformat(), "kpis": kpis,
            "trend": history, "environments": _group(rows, "environment"), "sites": _group(rows, "site"),
            "top": top, "accepted": _expiry(db.exceptions(), names, include_global_exceptions, today),
            "remediation": {"stats": stats, "overdue": overdue[:TOP], "overdue_total": len(overdue)},
            "changes": {"pending": len(pending),
                        "overdue": sum(1 for r in pending if change_review.is_overdue(r, today)),
                        "rejected": sum(1 for r in reviews if r["status"] == "rejected"),
                        "oldest": max(ages) if ages else None},
            "temporary": temporary, "compliance": compliance}


def to_pdf(report, scope, branding=None):
    """The report as a PDF (A4 portrait): returns the bytes."""
    from reportlab.graphics.shapes import Drawing, Line, PolyLine, String
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    cell = styles["BodyText"].clone("cell", fontSize=8, leading=10)
    head = styles["BodyText"].clone("head", fontSize=8, leading=10, textColor=colors.white, fontName="Helvetica-Bold")

    def table(header, body, widths):
        data = [[Paragraph(escape(h), head) for h in header]]
        data += [[Paragraph(escape("" if v is None else str(v)), cell) for v in row] for row in body]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2F6FED")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CCCCCC")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FB")])]))
        return t

    k = report["kpis"]
    from pyfrc2g_web.services import branding as brand

    story = brand.flowables(branding, styles, mm) + [Paragraph("Firewall security: executive report", styles["Title"]),
             Paragraph(escape(f"Scope: {scope} · generated {report['generated']} by PyFRC2G"), styles["Normal"]),
             Spacer(1, 4 * mm)]
    delta = "" if k["delta"] is None else f" ({k['delta']:+d} since {k['since']})"
    story.append(table(["Firewalls analysed", "Average risk score", "Critical findings", "High findings",
                        "Accepted risks"],
                       [[f"{k['analysed']} of {k['firewalls']}", f"{k['average'] if k['average'] is not None else '-'}"
                         f"{delta}", k["critical"], k["high"], k["accepted"]]], [34, 52, 32, 32, 32]))
    points = report["trend"]
    if len(points) > 1:
        width, height = 170 * mm, 45 * mm
        drawing = Drawing(width, height)
        x0, y0, w, h = 28, 14, width - 40, height - 24
        for tick in (0, 50, 100):
            y = y0 + h * tick / 100
            drawing.add(Line(x0, y, x0 + w, y, strokeColor=colors.HexColor("#DDDDDD")))
            drawing.add(String(4, y - 3, str(tick), fontSize=7))
        step = w / (len(points) - 1)
        drawing.add(PolyLine([c for i, p in enumerate(points) for c in (x0 + i * step, y0 + h * p["score"] / 100)],
                             strokeColor=colors.HexColor("#2F6FED"), strokeWidth=1.6))
        drawing.add(String(x0, 2, points[0]["date"], fontSize=7))
        drawing.add(String(x0 + w - 42, 2, points[-1]["date"], fontSize=7))
        drawing.add(String(x0, height - 8, "Average risk score over time", fontSize=8))
        story += [Spacer(1, 4 * mm), drawing]
    story += [Spacer(1, 3 * mm), Paragraph("By environment", styles["Heading2"]),
              table(["Environment", "Firewalls", "Average", "Worst", "Critical", "High", "Findings"],
                    [[e["name"], e["firewalls"], e["average"], e["worst"], e["critical"], e["high"], e["findings"]]
                     for e in report["environments"]], [40, 22, 22, 22, 22, 22, 22])]
    story += [Spacer(1, 3 * mm), Paragraph("By site", styles["Heading2"]),
              table(["Site", "Firewalls", "Average", "Worst", "Critical", "High", "Findings"],
                    [[e["name"], e["firewalls"], e["average"], e["worst"], e["critical"], e["high"], e["findings"]]
                     for e in report["sites"]], [40, 22, 22, 22, 22, 22, 22])]
    story += [Spacer(1, 3 * mm), Paragraph("Most exposed firewalls", styles["Heading2"]),
              table(["Firewall", "Environment", "Site", "Score", "Level", "Critical", "High"],
                    [[t["name"], t["environment"], t["site"], t["score"], t["level"], t["critical"], t["high"]]
                     for t in report["top"]], [36, 28, 28, 18, 24, 18, 18])]
    a = report["accepted"]
    story += [Spacer(1, 3 * mm), Paragraph("Accepted risks", styles["Heading2"]),
              Paragraph(escape(f"{a['active']} in force ({a['never']} without expiry), {a['pending']} waiting for "
                               f"approval, {a['expired']} expired."), styles["Normal"]),
              table(["Expires in", "Accepted risks"], [[label, n] for label, n in a["buckets"].items()], [60, 40])]
    if a["next"]:
        story += [Spacer(1, 2 * mm), table(["Next expirations", "Firewall", "Owner", "Date", "Days"],
                                           [[n["check"], n["gateway"], n["owner"], n["expires"], n["days"]]
                                            for n in a["next"]], [40, 40, 40, 26, 16])]
    r, c, t = report["remediation"], report["changes"], report["temporary"]
    counts = r["stats"]["counts"]
    story += [Spacer(1, 3 * mm), Paragraph("Follow-up", styles["Heading2"]),
              table(["Subject", "Figures"], [
                  ["Remediation", f"{r['stats']['active']} to do, {r['overdue_total']} overdue, "
                                  f"{counts.get('fixed', 0)} fixed"
                                  + (f", {r['stats']['mean_days_to_fix']} days on average to fix"
                                     if r["stats"]["mean_days_to_fix"] is not None else "")],
                  ["Rule changes", f"{c['pending']} to validate ({c['overdue']} overdue), {c['rejected']} rejected"
                                   + (f", oldest {c['oldest']} days" if c["oldest"] is not None else "")],
                  ["Temporary rules", f"{t['expired']} past their end date, {t['soon']} ending within 14 days"],
                  ["Rules to review", t["rules_to_review"]]], [40, 130])]
    if r["overdue"]:
        story += [Spacer(1, 2 * mm), table(["Overdue fixes", "Firewall", "Assigned to", "Due"],
                                           [[o["check"], o["gateway"], o["assignee"], o["due"]] for o in r["overdue"]],
                                           [50, 40, 40, 26])]
    story += [Spacer(1, 3 * mm), Paragraph("Compliance (controls met, indicative)", styles["Heading2"]),
              table(["Framework", "Automatic controls met", "Assessed", "To attest"],
                    [[f["name"], "-" if f["score"] is None else f"{f['score']} %", f"{f['assessed']} %", f["to_attest"]]
                     for f in report["compliance"]], [70, 40, 30, 30])]
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=14 * mm,
                      bottomMargin=14 * mm, title=f"PyFRC2G executive report: {scope}").build(story)
    return out.getvalue()
