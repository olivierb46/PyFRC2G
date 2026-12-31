"""
Compliance frameworks: which ones exist, how they are edited, evaluated and reported.

A framework is a name, a description, a scope and controls. A control is **automatic** (mapped to audit checks: it is
met for a firewall when none of its checks has an active finding) or **manual** (somebody attests that it is met or
not, until a date: what the rule base cannot tell, such as log retention). Three sources, merged by catalogue():

    built-in   in frameworks.py (ISO 27001, CIS, NIS2, PCI DSS, NIST, ANSSI): read only, can be duplicated
    pack       a YAML file of the folder frameworks/ next to this module: read only, can be duplicated
    custom     created or imported in the application (setting "frameworks"): editable

The scope (sites, tags, environments, firewalls: matching any of them) says which firewalls a framework applies to;
nothing = every firewall. It is kept in the setting "framework_scope", also for the built-in ones. A framework can
be switched off (setting "framework_disabled").

File format of a framework (import, export, packs):

    framework: Internal baseline
    description: optional
    scope: {sites: [Paris], tags: [prod], environments: [production], firewalls: []}   # optional
    controls:
      - {id: NET-1, title: No any-to-any rule, checks: [ANY_ANY]}
      - {id: LOG-1, title: Logs kept one year, manual: true, description: optional}
"""

import io
import logging
import os
from datetime import date

from pyfrc2g_web.services import frameworks as legacy
from pyfrc2g_web.services.frameworks import _CHECK, _NAME, FRAMEWORKS, FrameworkError, _hit

PACK_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "frameworks")
MAX_FILE_BYTES = 100_000
MAX_CUSTOM = 30
SCOPE_KEYS = ("sites", "tags", "environments", "firewalls")
EVIDENCE_LIMIT = 30


# ---------------------------------------------------------------------------
# Validation and files
# ---------------------------------------------------------------------------

def _scope(raw):
    """Normalise a scope ({sites, tags, environments, firewalls}: lists or comma separated texts)."""
    raw = raw if isinstance(raw, dict) else {}
    scope = {}
    for key in SCOPE_KEYS:
        value = raw.get(key) or []
        if isinstance(value, str):
            value = value.split(",")
        items = [str(v).strip() for v in value if str(v).strip()]
        if len(items) > 20 or any(len(v) > 64 for v in items):
            raise FrameworkError(f"Scope {key}: 20 entries of 64 characters at most.")
        scope[key] = list(dict.fromkeys(items))
    return scope


def normalise(data):
    """Validate the content of a framework file and return {name, description, scope, controls}."""
    if not isinstance(data, dict):
        raise FrameworkError("Expected a mapping with 'framework' and 'controls'.")
    name = str(data.get("framework") or data.get("name") or "").strip()
    if not _NAME.match(name):
        raise FrameworkError("The name of a framework: letters, digits, spaces, '.', ':', '(', ')', '/', '+' or '-' "
                             "(60 characters at most).")
    items = data.get("controls")
    if not isinstance(items, list) or not items:
        raise FrameworkError(f"{name}: at least one control is needed.")
    if len(items) > legacy.MAX_CONTROLS:
        raise FrameworkError(f"{name}: {legacy.MAX_CONTROLS} controls at most.")
    controls, seen = [], set()
    for number, item in enumerate(items, 1):
        if not isinstance(item, dict):
            raise FrameworkError(f"{name}: control {number} must be a mapping (id, title, checks).")
        control_id, title = str(item.get("id") or "").strip(), str(item.get("title") or "").strip()
        if not control_id or not title:
            raise FrameworkError(f"{name}: control {number} needs an id and a title.")
        if len(control_id) > 20 or len(title) > 160:
            raise FrameworkError(f"{name}: control {control_id}: id 20 characters, title 160 at most.")
        if control_id in seen:
            raise FrameworkError(f"{name}: the control {control_id} appears twice.")
        seen.add(control_id)
        manual = bool(item.get("manual")) or str(item.get("type") or "").lower() == "manual"
        checks = item.get("checks") or []
        if isinstance(checks, str):
            checks = checks.split(",")
        checks = [str(c).strip() for c in checks if str(c).strip()]
        bad = [c for c in checks if not _CHECK.match(c)]
        if bad or len(checks) > legacy.MAX_CHECKS:
            raise FrameworkError(f"{name}: control {control_id}: checks are names such as ANY_ANY or POLICY:<id> "
                                 f"({', '.join(bad) or 'too many'}).")
        if not manual and not checks:
            raise FrameworkError(f"{name}: control {control_id}: an automatic control needs at least one check "
                                 "(or mark it manual).")
        controls.append({"id": control_id, "title": title, "checks": checks, "manual": manual,
                         "description": str(item.get("description") or "").strip()[:300]})
    return {"name": name, "description": str(data.get("description") or "").strip()[:300],
            "scope": _scope(data.get("scope")), "controls": controls}


def parse_pack(text):
    """Parse a YAML or JSON framework file. Raise FrameworkError."""
    if len(text.encode("utf-8", "ignore")) > MAX_FILE_BYTES:
        raise FrameworkError(f"The file is too large ({MAX_FILE_BYTES // 1000} KB at most).")
    try:
        import yaml

        data = yaml.safe_load(text)
    except ImportError:
        import json

        data = json.loads(text)
    except Exception as e:
        raise FrameworkError(f"Invalid file: {e}") from e
    return normalise(data)


def to_yaml(framework):
    """The file of a framework (what an import accepts)."""
    import yaml

    data = {"framework": framework["name"]}
    if framework.get("description"):
        data["description"] = framework["description"]
    scope = {k: v for k, v in (framework.get("scope") or {}).items() if v}
    if scope:
        data["scope"] = scope
    controls = []
    for control in framework["controls"]:
        item = {"id": control["id"], "title": control["title"]}
        if control.get("checks"):
            item["checks"] = list(control["checks"])
        if control.get("manual"):
            item["manual"] = True
        if control.get("description"):
            item["description"] = control["description"]
        controls.append(item)
    data["controls"] = controls
    return yaml.safe_dump(data, sort_keys=False, allow_unicode=True, width=120)


# ---------------------------------------------------------------------------
# Catalogue
# ---------------------------------------------------------------------------

def _builtin():
    return [{"name": name, "description": "", "source": "builtin", "scope": _scope(None),
             "controls": [{"id": i, "title": t, "checks": list(c), "manual": False, "description": ""}
                          for i, t, c in controls]} for name, controls in FRAMEWORKS.items()]


def packs(directory=None):
    """The frameworks of the YAML files of the folder (invalid files are skipped with a warning)."""
    directory = directory or PACK_DIR
    found = []
    if not os.path.isdir(directory):
        return found
    for filename in sorted(os.listdir(directory)):
        if not filename.endswith((".yml", ".yaml")):
            continue
        try:
            with open(os.path.join(directory, filename), encoding="utf-8") as f:
                found.append(dict(parse_pack(f.read()), source="pack", file=filename))
        except (OSError, FrameworkError) as e:
            logging.warning(f"web: framework file {filename} skipped: {e}")
    return found


def catalogue(settings, directory=None):
    """Every framework in order (built-in, packs, custom) with its effective scope and whether it is enabled."""
    scopes = settings.get("framework_scope") or {}
    disabled = set(settings.get("framework_disabled") or [])
    result, names = [], set()
    custom = [dict(normalise(item), source="custom") for item in settings.get("frameworks") or []]
    for framework in _builtin() + packs(directory) + custom:
        if framework["name"] in names:
            continue  # The first one keeps a name.
        names.add(framework["name"])
        framework = dict(framework)
        if framework["name"] in scopes:
            framework["scope"] = _scope(scopes[framework["name"]])
        framework["enabled"] = framework["name"] not in disabled
        result.append(framework)
    return result


def find(settings, name):
    return next((f for f in catalogue(settings) if f["name"] == name), None)


def describe_scope(scope):
    parts = [f"{key}: {', '.join(scope[key])}" for key in SCOPE_KEYS if scope.get(key)]
    return " · ".join(parts) or "every firewall"


def in_scope(scope, gateway):
    """True when the firewall is in the scope (matching any of the listed sites, tags, environments, names)."""
    if not any(scope.get(key) for key in SCOPE_KEYS):
        return True
    return (gateway["name"] in scope.get("firewalls", []) or gateway.get("site") in scope.get("sites", [])
            or gateway.get("environment") in scope.get("environments", [])
            or bool(set(gateway.get("tags") or []) & set(scope.get("tags", []))))


def save_custom(db, framework, scope=None):
    """Create or replace a custom framework (by name) and keep its scope."""
    settings = db.settings()
    others = [f for f in settings.get("frameworks") or [] if f.get("name") != framework["name"]]
    if len(others) >= MAX_CUSTOM:
        raise FrameworkError(f"At most {MAX_CUSTOM} frameworks of your own.")
    stored = {k: framework[k] for k in ("name", "description", "controls")}
    scopes = dict(settings.get("framework_scope") or {})
    scopes[framework["name"]] = scope if scope is not None else framework.get("scope") or _scope(None)
    db.save_settings({"frameworks": others + [stored], "framework_scope": scopes})


def delete_custom(db, name):
    settings = db.settings()
    scopes = dict(settings.get("framework_scope") or {})
    scopes.pop(name, None)
    db.save_settings({"frameworks": [f for f in settings.get("frameworks") or [] if f.get("name") != name],
                      "framework_scope": scopes,
                      "framework_disabled": [n for n in settings.get("framework_disabled") or [] if n != name]})
    db.delete_attestations(name)


def set_enabled(db, name, enabled):
    off = [n for n in db.settings().get("framework_disabled") or [] if n != name]
    db.save_settings({"framework_disabled": off if enabled else off + [name]})


def set_scope(db, name, scope):
    scopes = dict(db.settings().get("framework_scope") or {})
    scopes[name] = _scope(scope)
    db.save_settings({"framework_scope": scopes})


def unique_name(settings, base):
    taken = {f["name"] for f in catalogue(settings)}
    name, n = f"{base} (copy)"[:60], 2
    while name in taken:
        name = f"{base} (copy {n})"[:60]
        n += 1
    return name


def migrate_legacy(db):
    """Move the frameworks written in the old text setting (custom_frameworks) into the new list. Return the count."""
    settings = db.settings()
    text = (settings.get("custom_frameworks") or "").strip()
    if not text:
        return 0
    try:
        parsed = legacy.parse_custom(text)
    except FrameworkError:
        return 0
    moved = 0
    for name, controls in parsed:
        framework = normalise({"framework": name, "controls": [
            {"id": i, "title": t, "checks": list(c)} for i, t, c in controls]})
        if not any(f["name"] == name for f in catalogue(db.settings())):
            save_custom(db, framework)
            moved += 1
    db.save_settings({"custom_frameworks": ""})
    if moved:
        db.add_event("system", "frameworks migrated", f"{moved} framework(s) moved to the new editor")
    return moved


# ---------------------------------------------------------------------------
# Evaluation
# ---------------------------------------------------------------------------

def attestation_state(attestation, today):
    """'attested' (met), 'not_met', 'expired' or 'missing' for the attestation of a manual control."""
    if not attestation:
        return "missing"
    until = attestation.get("valid_until")
    if until and until < today.isoformat():
        return "expired"
    return "attested" if attestation["status"] == "met" else "not_met"


def _findings(items, checks, key):
    out = []
    for item in items:
        for finding in item["data"].get(key) or []:
            if _hit(finding.get("CHECK") or "", checks) and len(out) < EVIDENCE_LIMIT:
                out.append({"firewall": item["gateway"]["name"], **{k: finding.get(k, "") for k in (
                    "SEVERITY", "CHECK", "RULE", "DETAIL", "REASON", "OWNER", "EXPIRES", "ACCEPTED BY",
                    "ACCEPTED ON", "SCOPE")}})
    return out


def evaluate_all(items, cat, attestations=None, today=None, evidence=False):
    """
    items: [{"gateway": labelled gateway, "data": analysis with the accepted risks applied, or None}].
    Return one result per enabled framework of the catalogue:
    {name, source, description, scope_text, firewalls: [names], analysed, score, coverage, controls: [...]}.
    The score only counts the automatic controls (percent met, over the firewalls in scope); the coverage says how
    much of the framework is assessed: automatic controls plus manual ones with a valid attestation.
    """
    today = today or date.today()
    attestations = attestations or {}
    results = []
    for framework in cat:
        if not framework.get("enabled", True):
            continue
        scoped = [i for i in items if i.get("data") and in_scope(framework["scope"], i["gateway"])]
        rows, met, total = [], 0, 0
        for control in framework["controls"]:
            row = {"id": control["id"], "title": control["title"], "checks": control["checks"],
                   "manual": control["manual"], "description": control.get("description", ""),
                   "total": len(scoped), "failing": [], "attestation": None}
            if control["manual"]:
                attestation = attestations.get((framework["name"], control["id"]))
                row["attestation"] = attestation
                row["status"] = attestation_state(attestation, today)
            else:
                row["failing"] = sorted(i["gateway"]["name"] for i in scoped if any(
                    _hit(f.get("CHECK") or "", control["checks"]) for f in i["data"].get("audit") or []))
                row["status"] = "no_analysis" if not scoped else ("not_met" if row["failing"] else "met")
                met += len(scoped) - len(row["failing"])
                total += len(scoped)
                if evidence:
                    row["findings"] = _findings(scoped, control["checks"], "audit")
                    row["accepted"] = _findings(scoped, control["checks"], "accepted")
            rows.append(row)
        manual = [r for r in rows if r["manual"]]
        assessed = len(rows) - len(manual) + sum(1 for r in manual if r["status"] in ("attested", "not_met"))
        results.append({
            "name": framework["name"], "source": framework["source"], "description": framework.get("description", ""),
            "scope": framework["scope"], "scope_text": describe_scope(framework["scope"]),
            "firewalls": sorted(i["gateway"]["name"] for i in scoped), "analysed": len(scoped),
            "score": round(100 * met / total) if total else None, "controls": rows,
            "coverage": {"controls": len(rows), "automatic": len(rows) - len(manual), "manual": len(manual),
                         "attested": sum(1 for r in manual if r["status"] == "attested"),
                         "not_met": sum(1 for r in manual if r["status"] == "not_met"),
                         "to_attest": sum(1 for r in manual if r["status"] in ("missing", "expired")),
                         "percent": round(100 * assessed / len(rows)) if rows else 0}})
    return results


def to_csv(results):
    import csv

    from pyfrc2g_web import csv_sanitizer

    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["FRAMEWORK", "CONTROL", "TITLE", "KIND", "CHECKS", "STATUS", "FIREWALLS ANALYSED",
                     "FIREWALLS NOT MET", "FIREWALLS", "ATTESTED BY", "ATTESTED ON", "VALID UNTIL", "COMMENT"])
    for framework in results:
        for c in framework["controls"]:
            a = c["attestation"] or {}
            writer.writerow([csv_sanitizer.cell(x) for x in (
                framework["name"], c["id"], c["title"], "manual" if c["manual"] else "automatic",
                " ".join(c["checks"]), c["status"], c["total"], len(c["failing"]), " ".join(c["failing"]),
                a.get("username", ""), a.get("attested", ""), a.get("valid_until") or "", a.get("comment", ""))])
    return out.getvalue()


# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------

def snapshot(db, day=None):
    """Record the score of every enabled framework for every firewall and for each site. Return the line count."""
    from pyfrc2g_web.services import dashboard_export, firewall_access

    day = day or date.today().isoformat()
    settings = db.settings()
    gateways = firewall_access.labelled_gateways(db)
    items = dashboard_export.collect(db, gateways)
    cat, attestations = catalogue(settings), db.attestations()
    lines = []
    for site in ["", *sorted({g["site"] for g in gateways if g["site"]})]:
        part = [i for i in items if not site or i["gateway"]["site"] == site]
        for result in evaluate_all(part, cat, attestations):
            if result["analysed"]:
                lines.append((result["name"], site, result["score"], result["coverage"]["percent"],
                              result["analysed"]))
    db.save_compliance_snapshot(day, lines)
    db.set_meta("compliance_snapshot", day)
    return len(lines)


def maybe_snapshot(db):
    """Record today's snapshot when it is missing (the scheduler does it daily; opening the page does it too)."""
    if db.get_meta("compliance_snapshot") != date.today().isoformat():
        snapshot(db)


# ---------------------------------------------------------------------------
# PDF report of one framework
# ---------------------------------------------------------------------------

STATUS_TEXT = {"met": "Met", "not_met": "Not met", "no_analysis": "No analysis", "attested": "Attested",
               "expired": "Attestation expired", "missing": "To attest"}


def to_pdf(result, history, scope_label, branding=None):
    """A PDF of one framework: summary, controls, evidence (findings, accepted risks, attestations), history."""
    from datetime import datetime
    from xml.sax.saxutils import escape

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    styles = getSampleStyleSheet()
    cell = styles["BodyText"].clone("cell", fontSize=8, leading=10)
    head = styles["BodyText"].clone("head", fontSize=8, leading=10, textColor=colors.white, fontName="Helvetica-Bold")

    def table(header, rows, widths):
        data = [[Paragraph(escape(h), head) for h in header]]
        data += [[Paragraph(escape("" if v is None else str(v)), cell) for v in row] for row in rows]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2F6FED")),
                               ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#CCCCCC")),
                               ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F5F7FB")])]))
        return t

    cov = result["coverage"]
    from pyfrc2g_web.services import branding as brand

    story = brand.flowables(branding, styles, mm)
    story += [Paragraph(escape(f"Compliance report: {result['name']}"), styles["Title"]),
              Paragraph(escape(f"Generated {datetime.now():%Y-%m-%d %H:%M} by PyFRC2G · scope of the framework: "
                               f"{result['scope_text']} · view: {scope_label}"), styles["Normal"]), Spacer(1, 3 * mm)]
    if result["description"]:
        story += [Paragraph(escape(result["description"]), styles["Normal"]), Spacer(1, 3 * mm)]
    story.append(table(["Automatic controls met", "Firewalls analysed", "Coverage", "Manual controls"], [[
        "-" if result["score"] is None else f"{result['score']} %", result["analysed"],
        f"{cov['percent']} % assessed ({cov['automatic']} automatic, {cov['attested'] + cov['not_met']} attested)",
        f"{cov['manual']}: {cov['attested']} attested met, {cov['not_met']} not met, {cov['to_attest']} to attest"]],
        [38, 32, 52, 58]))
    story.append(Paragraph(escape(
        "Indicative mapping of the audit checks of the firewall rules to the controls: a guide for audit "
        "preparation, not a certification. An automatic control is met for a firewall when none of its checks has an "
        "active finding (accepted risks are left out and listed below); a manual control holds the attestation of "
        "a person."), styles["Italic"]))
    story += [Spacer(1, 4 * mm), Paragraph("Controls", styles["Heading2"]), table(
        ["Control", "Title", "Kind", "Status", "Firewalls not meeting it / attestation"],
        [[c["id"], c["title"], "manual" if c["manual"] else "automatic", STATUS_TEXT.get(c["status"], c["status"]),
          (", ".join(c["failing"]) if not c["manual"] else (
              f"{c['attestation']['username']}, {c['attestation']['attested']}"
              + (f", valid until {c['attestation']['valid_until']}" if c["attestation"].get("valid_until") else "")
              + (f": {c['attestation']['comment']}" if c["attestation"].get("comment") else "")
              if c["attestation"] else c["description"]))] for c in result["controls"]],
        [22, 62, 18, 24, 54])]
    if len(history) > 1:
        story += [Spacer(1, 4 * mm), Paragraph("History of the automatic controls met", styles["Heading2"]),
                  table(["Date", "Controls met", "Assessed"], [[p["date"], f"{p['score']} %", f"{p['assessed']} %"]
                                                              for p in history[-12:]], [40, 40, 40])]
    story.append(PageBreak())
    story.append(Paragraph("Evidence", styles["Heading2"]))
    shown = False
    for c in result["controls"]:
        if c["manual"]:
            continue
        if not c.get("findings") and not c.get("accepted"):
            continue
        shown = True
        story.append(Paragraph(escape(f"{c['id']} - {c['title']}"), styles["Heading3"]))
        if c["findings"]:
            story += [Paragraph("Active findings", styles["Normal"]), table(
                ["Firewall", "Severity", "Check", "Rule", "Detail"],
                [[f["firewall"], f["SEVERITY"], f["CHECK"], f["RULE"], f["DETAIL"]] for f in c["findings"]],
                [28, 18, 28, 52, 54])]
        if c["accepted"]:
            story += [Spacer(1, 2 * mm), Paragraph("Accepted risks (left out of the control)", styles["Normal"]),
                      table(["Firewall", "Check", "Rule", "Reason", "Owner", "Accepted by", "Expires", "Scope"],
                            [[f["firewall"], f["CHECK"], f["RULE"], f["REASON"], f["OWNER"],
                              f"{f['ACCEPTED BY']} {f['ACCEPTED ON']}".strip(), f["EXPIRES"] or "never", f["SCOPE"]]
                             for f in c["accepted"]], [22, 22, 36, 38, 16, 22, 16, 18])]
        story.append(Spacer(1, 3 * mm))
    if not shown:
        story.append(Paragraph("No finding and no accepted risk on the automatic controls.", styles["Normal"]))
    out = io.BytesIO()
    SimpleDocTemplate(out, pagesize=A4, leftMargin=12 * mm, rightMargin=12 * mm, topMargin=12 * mm,
                      bottomMargin=12 * mm, title=f"PyFRC2G compliance: {result['name']}").build(story)
    return out.getvalue()
