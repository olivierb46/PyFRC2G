"""
Getting started: the steps of a new installation, with what is done detected from the data, for the administrators
(dashboard card). It goes away when everything is done, or when it is dismissed.
"""

STEPS = (
    ("firewall", "Add a firewall or upload a configuration file", "A first analysis is what everything else reads.",
     "admin.firewalls"),
    ("zones", "Set the trust level of your zones", "So that a DMZ reaching the LAN is reported (Settings).",
     "admin.settings"),
    ("frameworks", "Choose the compliance frameworks", "Switch off the ones that do not apply, limit them to a scope.",
     "main.compliance_frameworks"),
    ("alerts", "Set up alerts or scheduled reports", "E-mail, Slack or Teams, and reports sent on a schedule.",
     "admin.notifications"),
    ("schedule", "Plan the analyses", "Analyse the API firewalls on their own, every few hours.", "admin.settings"),
    ("users", "Invite your colleagues", "Operators, auditors and viewers, or single sign-on.", "admin.users"),
    ("backup", "Download a backup", "Keep a copy of the database and note the encryption key.", "admin.backup"),
)


def status(db):
    """[{key, title, help, endpoint, done}] in order."""
    from pyfrc2g_web import fwopts

    settings = db.settings()
    firewalls = db.firewalls()
    api = [f for f in firewalls if f["enabled"]]
    done = {
        "firewall": bool(db.gateways()),
        "zones": bool((settings.get("zone_levels") or "").strip()) or any(
            (fwopts.options(f).get("zone_levels") or "").strip() for f in firewalls),
        "frameworks": bool(settings.get("framework_disabled") or settings.get("frameworks")
                           or settings.get("framework_scope")) or db.get_meta("onboarding:frameworks") == "1",
        "alerts": bool(db.channels()) or bool(db.schedules()),
        "schedule": not api or bool((settings.get("schedule") or "").strip()) or any(
            fwopts.options(f).get("schedule_mode") == "custom" for f in api),
        "users": db.count_users() > 1,
        "backup": db.get_meta("onboarding:backup") == "1",
    }
    return [{"key": k, "title": t, "help": h, "endpoint": e, "done": done[k]} for k, t, h, e in STEPS]


def visible(db):
    """The steps to show, or [] when the card is dismissed or everything is done."""
    if db.get_meta("onboarding:dismissed") == "1":
        return []
    steps = status(db)
    return [] if all(s["done"] for s in steps) else steps
