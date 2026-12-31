"""
Trust zones in the web application: the levels are set before the analysis (Administration > Settings for every
firewall, and the Settings of a firewall for its own, which win), passed to the engine, which raises the
ZONE_TRUST findings (see pyfrc2g.analysis.zones).

Changing the levels does not need a new analysis to be seen: the findings are computed again from the zone matrix
stored with the latest analysis of each firewall (refresh), then the reports are regenerated in the background.
"""

import fnmatch

from pyfrc2g.analysis import risk
from pyfrc2g.analysis.audit import sort_findings
from pyfrc2g.analysis.zones import CHECK, is_pattern, trust_findings

from pyfrc2g_web.services import accepted_risks, firewall_options

SPECIAL = ("Firewall", "Internet")


def gateway_levels(db, gateway, settings=None):
    """{zone: level} that apply to a gateway row of db.gateways()."""
    settings = settings if settings is not None else db.settings()
    firewall = db.firewall(gateway["firewall_id"]) if gateway.get("firewall_id") else None
    opts = firewall_options.options(firewall) if firewall else (
        firewall_options.options({"config": gateway["options"]}) if gateway.get("options") is not None else None)
    return firewall_options.zone_levels(opts, settings)


def known(db, gateways=None):
    """{zone name: [firewalls]} of the zones seen in the stored zone matrices (what can be given a level)."""
    zones = {}
    for gw in gateways if gateways is not None else db.gateways():
        analyses = db.analyses(gw["id"])
        matrix = (db.analysis(analyses[0]["id"])["data"].get("matrix") or {}) if analyses else {}
        cells = matrix.get("cells") or {}
        for name in matrix.get("sources") or []:
            if name in SPECIAL or cells.get(f"{name}|Internet") == ["-", ""]:  # The Internet side is not a zone.
                continue
            zones.setdefault(name, []).append(gw["name"])
    return dict(sorted(zones.items(), key=lambda item: item[0].lower()))


def rows(text, detected):
    """
    Lines of the zone table: the zones seen in the analyses ({name: [firewalls]}), then the zones that have a
    level but are not seen (kept, so they can still be changed), each with its level ('' = none).
    """
    from pyfrc2g.analysis.zones import ZoneError, parse_lines

    try:
        configured = parse_lines(text or "")
    except ZoneError:
        configured = {}
    by_name = {name.lower(): level for name, level in configured.items()}
    lines = [{"name": name, "level": by_name.get(name.lower(), ""), "firewalls": firewalls}
             for name, firewalls in detected.items()]
    seen = {name.lower() for name in detected}
    for name, level in configured.items():
        if name.lower() in seen:
            continue
        line = {"name": name, "level": level, "firewalls": [], "matches": []}
        if is_pattern(name):  # A pattern: the zones it covers in the analyses.
            for zone, firewalls in detected.items():
                if fnmatch.fnmatchcase(zone.lower(), name.lower()) and zone.lower() not in by_name:
                    line["matches"].append(zone)
                    line["firewalls"] += [f for f in firewalls if f not in line["firewalls"]]
        lines.append(line)
    return lines


def refresh(db, names=None):
    """
    Compute the ZONE_TRUST findings again for the latest analysis of the firewalls (all, or the given names), from
    the stored zone matrix, and update the findings, the score and the dashboard figures. Return the number of
    firewalls updated.
    """
    exceptions_list = db.exceptions()
    settings = db.settings()
    done = 0
    for gw in db.gateways():
        if names is not None and gw["name"] not in names:
            continue
        analyses = db.analyses(gw["id"])
        if not analyses:
            continue
        analysis = db.analysis(analyses[0]["id"])
        data = analysis["data"]
        if not data.get("matrix"):
            continue
        everything = data.get("audit_all")
        if everything is None:
            everything = list(data.get("audit") or [])
        kept = [f for f in everything if f.get("CHECK") != CHECK]
        levels = gateway_levels(db, gw, settings)
        interface_map = (data.get("maps") or {}).get("interface_map") or {}
        data["audit_all"] = sort_findings(kept + trust_findings(data["matrix"], levels, gw["name"], interface_map))
        accepted_risks.apply(data, exceptions_list, gw["name"], force=True)
        data["risk"]["level"] = risk.level(data["risk"]["score"]) if data.get("risk", {}).get("score") is not None \
            else data["risk"].get("level")
        db.update_analysis_data(analysis["id"], data)
        db.update_gateway_summary(gw["id"], accepted_risks.summary(data))
        done += 1
    return done


def inherited(settings, zone_rows):
    """The global levels as they apply to the zone lines of a firewall (a pattern covers the zones it matches)."""
    from pyfrc2g.analysis.zones import resolve_levels

    from pyfrc2g_web.services import firewall_options

    return resolve_levels(firewall_options.zone_levels(None, settings), None, [r["name"] for r in zone_rows])
