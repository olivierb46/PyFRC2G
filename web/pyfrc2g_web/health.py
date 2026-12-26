"""
The state of the installation at a glance, for the administrators: what ran lately, what failed, how old the
analyses and the backup are, whether the background workers are alive, the size of the database, the event chain,
the signing key.
"""

import os
import threading
import time
from datetime import datetime

WORKERS = (("pyfrc2g-runner", "Analysis runner"), ("pyfrc2g-scheduler", "Scheduler"),
           ("pyfrc2g-notify", "Notification sender"))


def _age_hours(text, moment=None):
    try:
        return round(((moment or time.time()) - datetime.strptime(text, "%Y-%m-%d %H:%M:%S").timestamp()) / 3600, 1)
    except (TypeError, ValueError):
        return None


def _last_event(db, action):
    with db._conn() as c:
        row = c.execute("SELECT time FROM events WHERE action=? ORDER BY id DESC LIMIT 1", (action,)).fetchone()
    return row[0] if row else None


def _count_events(db, action, since):
    with db._conn() as c:
        return c.execute("SELECT COUNT(*) FROM events WHERE action=? AND time >= ?", (action, since)).fetchone()[0]


def collect(db, app=None, moment=None):
    """A list of checks {"name", "state": ok | warn | bad, "detail"} and the table of firewalls."""
    moment = moment or time.time()
    day_ago = datetime.fromtimestamp(moment - 86400).strftime("%Y-%m-%d %H:%M:%S")
    checks = []
    alive = {t.name for t in threading.enumerate()}
    for name, label in WORKERS:
        if name == "pyfrc2g-notify" and not getattr(db, "notifier", None):
            continue
        if name != "pyfrc2g-notify" and app is not None and getattr(app, "runner", None) is None:
            checks.append({"name": label, "state": "warn", "detail": "not started in this process"})
            continue
        checks.append({"name": label, "state": "ok" if name in alive else "bad",
                       "detail": "running" if name in alive else "stopped: restart the application"})
    runner = getattr(app, "runner", None) if app is not None else None
    if runner is not None:
        waiting = runner.queue.qsize()
        checks.append({"name": "Analyses waiting", "state": "ok" if waiting < 5 else "warn", "detail": str(waiting)})
    notifier = getattr(db, "notifier", None)
    if notifier is not None:
        failed = _count_events(db, "notification failed", day_ago)
        sent = _count_events(db, "notification sent", day_ago)
        checks.append({"name": "Notifications (24 h)", "state": "ok" if not failed else "warn",
                       "detail": f"{sent} sent, {failed} failed, {notifier.queue.qsize()} waiting"
                                 + ("" if notifier.cfg["smtp"] else " · no mail server configured")})
    backup = _last_event(db, "backup downloaded")
    age = _age_hours(backup, moment)
    checks.append({"name": "Last backup", "state": "ok" if age is not None and age < 24 * 8 else "warn",
                   "detail": f"{backup} ({age:.0f} h ago)" if age is not None else "never downloaded"})
    try:
        size = os.path.getsize(db.path) / 1048576
        checks.append({"name": "Database", "state": "ok" if size < 2048 else "warn", "detail": f"{size:.1f} MB"})
    except OSError:
        pass
    failed_runs = db.runs(limit=20, accept=lambda r: r["status"] == "failed")
    recent = [r for r in failed_runs if (_age_hours(r.get("finished") or r.get("queued"), moment) or 1e9) < 24]
    checks.append({"name": "Failed analyses (24 h)", "state": "ok" if not recent else "bad",
                   "detail": str(len(recent))})
    from pyfrc2g_web import auditexport

    key = auditexport.active(db)
    key_age = _age_hours(key["created"], moment) if key["created"][:1].isdigit() else None
    checks.append({"name": "Audit signing key", "state": "ok" if key_age is None or key_age < 24 * 800 else "warn",
                   "detail": f"{key['id']} since {key['created']}" + (" (over two years: consider a rotation)"
                                                                       if key_age and key_age >= 24 * 730 else "")})
    settings = db.settings()
    if settings.get("audit_export_enabled"):
        checks.append({"name": "Monthly signed export", "state": "ok",
                       "detail": f"last period sent: {db.get_meta('audit_export_period') or 'none yet'}"})
    firewalls = []
    hours = int(settings.get("notify_stale_hours") or 0)
    for gw in db.gateways():
        age = _age_hours(gw.get("updated"), moment)
        stale = bool(hours and age is not None and age > hours)
        firewalls.append({"name": gw["name"], "updated": gw.get("updated") or "never", "age": age, "stale": stale,
                          "score": gw.get("score")})
    firewalls.sort(key=lambda f: -(f["age"] or 0))
    return {"checks": checks, "firewalls": firewalls}
