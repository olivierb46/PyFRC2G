"""
The menu of the application: sections by task (Firewalls, Findings, Compliance, Tools, Administration, Integrations),
one entry each in the side bar. The pages of a section are shown as tabs at the top of each of them, so the side bar
stays short and a page is always one click from its neighbours. A tab (and a section with no tab) is left out for a
user whose role does not allow it.

Two views: "simple" shows the everyday tabs and folds the others behind a "More" button; "expert" shows them all.
Each user chooses (account menu); by default administrators and auditors start in expert, the others in simple.
"""

from flask import current_app, g, request, url_for

from pyfrc2g_web import security
from pyfrc2g_web.services import firewall_access

# (key, title, icon, tabs); a tab is (label, endpoint, other endpoint prefixes that keep it active, permission,
# expert only). permission: None = everybody, "manage", "audit" (and not restricted to some firewalls),
# "manage_or_audit". A tab marked expert is folded behind "More" in the simple view.
SECTIONS = (
    ("firewalls", "Firewalls", "firewall", (
        ("Analyses", "main.runs", ("main.run",), None, False),
        ("Configuration files", "main.uploads", (), None, False),
        ("Evolution", "main.trends", ("main.compare", "main.reference"), None, False),
        ("Cleanup", "main.cleanup_overview", ("main.cleanup",), None, False),
    )),
    ("findings", "Findings", "accepted", (
        ("Remediation", "main.remediation_list", ("main.remediation",), None, False),
        ("Change review", "main.change_review", (), None, False),
        ("Recertification", "main.recertify", ("main.recertify",), None, False),
        ("Accepted risks", "admin.exceptions", (), "manage_or_audit", True),
        ("Periodic reviews", "main.review_plans", (), None, True),
        ("Owners", "main.owners_view", (), None, True),
    )),
    ("compliance", "Compliance", "compliance", (
        ("Compliance", "main.compliance", ("main.compliance", "main.executive"), None, False),
    )),
    ("tools", "Tools", "flows", (
        ("Test a flow", "main.flows", ("main.simulate",), None, False),
    )),
    ("admin", "Administration", "settings", (
        ("API firewalls", "admin.firewalls", ("admin.firewall",), "manage", False),
        ("Settings", "admin.settings", (), "manage", False),
        ("Policies", "admin.policies", ("admin.polic",), "manage", False),
        ("Score targets", "admin.targets", (), "manage", False),
        ("Teams", "admin.teams_page", (), "manage", True),
        ("Health", "admin.health_page", (), "manage", True),
        ("Users", "admin.users", (), "manage", False),
        ("Sessions", "admin.sessions", (), "manage", True),
        ("Backup & keys", "admin.backup", (), "manage", True),
        ("Event log", "admin.events", (), "manage_or_audit", True),
    )),
    ("integrations", "Integrations", "bell", (
        ("Notifications", "admin.notifications", ("admin.notif",), "manage", False),
        ("CISO Assistant", "admin.ciso", (), "manage", False),
        ("API tokens", "admin.tokens", (), "manage", True),
    )),
)
MODES = ("simple", "expert")
EXPERT_BY_DEFAULT = ("admin", "auditor")


def mode_key(user_id):
    return f"ui_mode:{int(user_id)}"


def mode_of(db, user):
    """"simple" or "expert" for the user: the choice made, else the default of the role."""
    saved = db.get_meta(mode_key(user["id"]))
    if saved in MODES:
        return saved
    return "expert" if user["role"] in EXPERT_BY_DEFAULT else "simple"


def _allowed(permission):
    if permission is None:
        return True
    if permission == "manage":
        return security.can("manage")
    return security.can("manage") or (security.can("audit") and not firewall_access.is_restricted())


def model(pending_changes=0, mode="expert"):
    """{"sections": [...], "current": the section of the page or None, "mode": ...}: what the side bar and the tabs
    show. In the simple view the expert tabs go to section["more"] (the active one stays in the row)."""
    endpoint = request.endpoint or ""
    sections, current = [], None
    for key, title, icon, tabs in SECTIONS:
        shown = []
        for label, tab_endpoint, prefixes, permission, expert in tabs:
            if not _allowed(permission):
                continue
            active = endpoint == tab_endpoint or any(endpoint.startswith(p) for p in prefixes)
            shown.append({"label": label, "url": url_for(tab_endpoint), "active": active, "expert": expert,
                          "count": pending_changes if tab_endpoint == "main.change_review" else 0})
        if not shown:
            continue
        folded = [t for t in shown if t["expert"] and not t["active"]] if mode == "simple" else []
        row = [t for t in shown if t not in folded]
        section = {"key": key, "title": title, "icon": icon, "url": shown[0]["url"], "tabs": row, "more": folded,
                   "active": any(t["active"] for t in shown)}
        if section["active"]:
            current = section
        sections.append(section)
    pages = [{"label": "Dashboard", "section": "", "url": url_for("main.dashboard")}]
    pages += [{"label": t["label"], "section": sec["title"], "url": t["url"]}
              for sec in sections for t in sec["tabs"] + sec["more"]]
    pages += [{"label": "Inbox", "section": "", "url": url_for("main.inbox_page")},
              {"label": "My account", "section": "", "url": url_for("main.account")},
              {"label": "How it works", "section": "", "url": url_for("main.help_page")}]
    return {"sections": sections, "current": current, "mode": mode, "pages": pages}


def current_model():
    """The menu of the request (computed once): the view of the signed-in user, expert when nobody is signed in."""
    if "nav_model" not in g:
        mode = mode_of(current_app.db, g.user) if g.get("user") else "expert"
        g.nav_model = model(firewall_access.pending_changes(), mode)
    return g.nav_model


def current_mode():
    return current_model()["mode"]
