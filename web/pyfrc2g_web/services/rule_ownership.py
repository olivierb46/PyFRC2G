"""
Rule ownership and periodic review: each rule of a firewall can carry an owner, a ticket reference and a
comment, and a review date. A rule not reviewed for `review_months` months is overdue.

A rule can also be marked temporary with an end date (a note field): once it has passed the rule must be removed,
and the rule shows up in the cleanup plan, the reminders and the alerts of the channels subscribed to them.

Rules are identified by their RULE ID, else by their text (the same key as the accepted risks), so the notes
survive new analyses.
"""

from datetime import date

from pyfrc2g.analysis.exceptions import rule_key


def months_between(start, end):
    return (end.year - start.year) * 12 + end.month - start.month - (1 if end.day < start.day else 0)


def status(note, months, today=None):
    """Return 'never', 'overdue' or 'ok' for the note of a rule (None = no note); 'off' when reviews are disabled."""
    if not months:
        return "off"
    reviewed = (note or {}).get("reviewed")
    if not reviewed:
        return "never"
    try:
        last = date.fromisoformat(reviewed)
    except ValueError:
        return "never"
    return "overdue" if months_between(last, today or date.today()) >= months else "ok"


SOON_DAYS = 14


def temporary(note, today=None):
    """Return ('', None) for a permanent rule, else ('expired' | 'soon' | 'active', days left, negative if past)."""
    end = (note or {}).get("expires")
    if not end:
        return "", None
    try:
        left = (date.fromisoformat(end) - (today or date.today())).days
    except ValueError:
        return "", None
    return ("expired" if left < 0 else "soon" if left <= SOON_DAYS else "active"), left


def rows(data, notes, months, today=None):
    """Return the enabled, non-automatic rules of an analysis with their note and review status."""
    out = []
    for rule in data.get("rules") or []:
        if str(rule.get("DISABLED") or "") in ("True", "1") or str(rule.get("AUTOMATIC") or "") in ("True", "1"):
            continue
        key = rule_key(rule)
        note = notes.get(key)
        state, left = temporary(note, today)
        out.append({"key": key, "rule": rule, "note": note or {}, "status": status(note, months, today),
                    "temp": state, "temp_left": left})
    return out


def counts(items):
    result = {"never": 0, "overdue": 0, "ok": 0, "off": 0}
    for item in items:
        result[item["status"]] += 1
    result["temporary"] = sum(1 for item in items if item.get("temp"))
    result["temp_expired"] = sum(1 for item in items if item.get("temp") == "expired")
    return result


def expired_temporary(data, notes, today=None):
    """[(rule key, end date, rule)] of the temporary rules of an analysis whose end date has passed."""
    return [(i["key"], i["note"]["expires"], i["rule"]) for i in rows(data, notes, 0, today)
            if i["temp"] == "expired"]


def remind(db, today=None):
    """
    Audit events (and alerts) once per firewall when its number of rules to review changes, or when temporary
    rules pass their end date. Return the events raised.
    """
    from pyfrc2g_web.services import notify

    months = int(db.settings().get("review_months") or 0)
    raised = 0
    for gw in db.gateways():
        analyses = db.analyses(gw["id"])
        if not analyses:
            continue
        data = db.analysis(analyses[0]["id"])["data"]
        notes = db.rule_notes(gw["name"])
        expired = expired_temporary(data, notes, today)
        stamp = ",".join(sorted(key for key, _, _ in expired))
        if expired and db.get_meta(f"temp_expired:{gw['name']}") != stamp:
            db.add_event("system", "temporary rules expired",
                         f"{gw['name']}: {len(expired)} temporary rule(s) past their end date")
            notify.temporary_alert(db, gw["name"], [(key, end) for key, end, _ in expired])
            raised += 1
        db.set_meta(f"temp_expired:{gw['name']}", stamp)
        if not months:
            continue
        stats = counts(rows(data, notes, months, today))
        due = stats["never"] + stats["overdue"]
        key = f"review_due:{gw['name']}"
        if due and db.get_meta(key) != str(due):
            db.add_event("system", "rules to review", f"{gw['name']}: {stats['overdue']} overdue, "
                         f"{stats['never']} never reviewed (review every {months} months)")
            raised += 1
        db.set_meta(key, str(due))
    return raised
