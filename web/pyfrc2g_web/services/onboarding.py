"""
Getting started: the steps of a new installation, with what is done detected from the data, for the administrators
(dashboard card). It goes away when everything is done, or when it is dismissed.
"""

# (key, title, help, endpoint, required): the first three steps are what it takes to get a first result; the others
# are shown folded under "Go further".
STEPS = (
    ("firewall", "Add a firewall or upload a configuration file", "A firewall to read: by API, or from a backup.",
     "admin.firewalls", True),
    ("analysis", "Run a first analysis", "The analysis is what every page reads.", "main.runs", True),
    ("zones", "Set the trust level of your zones", "So that a DMZ reaching the LAN is reported (Settings).",
     "admin.settings", True),
    ("frameworks", "Choose the compliance frameworks", "Switch off the ones that do not apply, limit them to a scope.",
     "main.compliance_frameworks", False),
    ("alerts", "Set up alerts or scheduled reports", "E-mail, Slack or Teams, a weekly digest, reports on a schedule.",
     "admin.notifications", False),
    ("schedule", "Plan the analyses", "Analyse the API firewalls on their own, every few hours.", "admin.settings",
     False),
    ("users", "Invite your colleagues", "Operators, auditors and viewers, or single sign-on.", "admin.users", False),
    ("backup", "Download a backup", "Keep a copy of the database and note the encryption key.", "admin.backup",
     False),
)


def status(db):
    """[{key, title, help, endpoint, done}] in order."""
    from pyfrc2g_web.services import firewall_options

    settings = db.settings()
    firewalls = db.firewalls()
    api = [f for f in firewalls if f["enabled"]]
    done = {
        "firewall": bool(firewalls) or bool(db.uploads(1)) or bool(db.gateways()),
        "analysis": bool(db.gateways()),
        "zones": bool((settings.get("zone_levels") or "").strip()) or any(
            (firewall_options.options(f).get("zone_levels") or "").strip() for f in firewalls),
        "frameworks": bool(settings.get("framework_disabled") or settings.get("frameworks")
                           or settings.get("framework_scope")) or db.get_meta("onboarding:frameworks") == "1",
        "alerts": bool(db.channels()) or bool(db.schedules()),
        "schedule": not api or bool((settings.get("schedule") or "").strip()) or any(
            firewall_options.options(f).get("schedule_mode") == "custom" for f in api),
        "users": db.count_users() > 1,
        "backup": db.get_meta("onboarding:backup") == "1",
    }
    return [{"key": k, "title": t, "help": h, "endpoint": e, "done": done[k], "required": r} for k, t, h, e, r in STEPS]


def visible(db):
    """The steps to show, or [] when the card is dismissed or everything is done."""
    if db.get_meta("onboarding:dismissed") == "1":
        return []
    steps = status(db)
    return [] if all(s["done"] for s in steps) else steps
