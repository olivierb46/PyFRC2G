"""
The menu of the application: five sections by task (Firewalls, Findings, Compliance, Tools, Administration), one
entry each in the side bar. The pages of a section are shown as tabs at the top of each of them, so the side bar stays
short and a page is always one click from its neighbours. A tab (and a section with no tab) is left out for a user
whose role does not allow it.
"""

from flask import request, url_for

from pyfrc2g_web import access, security

# (key, title, icon, tabs); a tab is (label, endpoint, other endpoint prefixes that keep it active, permission).
# permission: None = everybody, "manage", "audit" (and not restricted to some firewalls), "manage_or_audit".
SECTIONS = (
    ("firewalls", "Firewalls", "firewall", (
        ("Analyses", "main.runs", ("main.run",), None),
        ("Configuration files", "main.uploads", (), None),
        ("Compare", "main.compare", (), None),
        ("Trends", "main.trends", (), None),
    )),
    ("findings", "Findings", "accepted", (
        ("Remediation", "main.remediation_list", (), None),
        ("Accepted risks", "admin.exceptions", (), "manage_or_audit"),
        ("Change review", "main.change_review", (), None),
        ("Periodic reviews", "main.review_plans", (), None),
        ("Owners", "main.owners_view", (), None),
    )),
    ("compliance", "Compliance", "compliance", (
        ("Compliance", "main.compliance", ("main.compliance",), None),
        ("Executive report", "main.executive_report", (), None),
    )),
    ("tools", "Tools", "flows", (
        ("Flow search", "main.flows", (), None),
        ("Simulate a rule", "main.simulate_rule", (), None),
    )),
    ("admin", "Administration", "settings", (
        ("API firewalls", "admin.firewalls", ("admin.firewall",), "manage"),
        ("Settings", "admin.settings", (), "manage"),
        ("Policies", "admin.policies", ("admin.polic",), "manage"),
        ("CISO Assistant", "admin.ciso", (), "manage"),
        ("Notifications", "admin.notifications", ("admin.notif",), "manage"),
        ("Users", "admin.users", (), "manage"),
        ("Sessions", "admin.sessions", (), "manage"),
        ("API tokens", "admin.tokens", (), "manage"),
        ("Event log", "admin.events", (), "manage_or_audit"),
        ("Backup & keys", "admin.backup", (), "manage"),
    )),
)


def _allowed(permission):
    if permission is None:
        return True
    if permission == "manage":
        return security.can("manage")
    return security.can("manage") or (security.can("audit") and not access.is_restricted())


def model(pending_changes=0):
    """{"sections": [...], "current": the section of the page or None}: what the side bar and the tabs show."""
    endpoint = request.endpoint or ""
    sections, current = [], None
    for key, title, icon, tabs in SECTIONS:
        shown = []
        for label, tab_endpoint, prefixes, permission in tabs:
            if not _allowed(permission):
                continue
            active = endpoint == tab_endpoint or any(endpoint.startswith(p) for p in prefixes)
            shown.append({"label": label, "url": url_for(tab_endpoint), "active": active,
                          "count": pending_changes if tab_endpoint == "main.change_review" else 0})
        if not shown:
            continue
        section = {"key": key, "title": title, "icon": icon, "url": shown[0]["url"], "tabs": shown,
                   "active": any(t["active"] for t in shown)}
        if section["active"]:
            current = section
        sections.append(section)
    return {"sections": sections, "current": current}
