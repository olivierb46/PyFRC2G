"""
Personal preferences kept (encrypted) in the database: the e-mail address for the notices, and an absence with a
delegate. A person who is away has the findings assigned to them handed to the delegate (see delegation()).
"""

import json
import logging
import re
from datetime import date

KEY = "prefs:{}"
_EMAIL = re.compile(r"^[A-Za-z0-9._%+'-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}$")
_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
MAX_HOPS = 3


class PrefsError(ValueError):
    pass


def get(db, user_id):
    """{"email", "notify_email", "absence": {"from", "to", "delegate"} or None}."""
    try:
        data = json.loads(db.get_secret(KEY.format(user_id)) or "{}")
    except ValueError:
        data = {}
    return {"email": data.get("email") or "", "notify_email": bool(data.get("notify_email")),
            "absence": data.get("absence") or None}


def save(db, user_id, email, notify_email, absence):
    db.set_secret(KEY.format(user_id), json.dumps({"email": email, "notify_email": bool(notify_email),
                                                   "absence": absence}))


def parse_email(text, parse_recipients=None, cfg=None):
    """The address, or "" when empty; raise PrefsError. `parse_recipients(text, cfg)` applies the domain policy."""
    text = (text or "").strip()
    if not text:
        return ""
    if not _EMAIL.match(text):
        raise PrefsError("That e-mail address does not look right.")
    if parse_recipients and cfg:
        try:
            parse_recipients(text, cfg)
        except ValueError as e:
            raise PrefsError(str(e)) from e
    return text


def parse_absence(start, end, delegate, usernames, own, today=None):
    """{"from", "to", "delegate"} or None when everything is empty. Raise PrefsError."""
    start, end, delegate = (start or "").strip(), (end or "").strip(), (delegate or "").strip()
    if not (start or end or delegate):
        return None
    if not (_DATE.match(start) and _DATE.match(end)):
        raise PrefsError("Absence: give the first and the last day (YYYY-MM-DD).")
    try:
        first, last = date.fromisoformat(start), date.fromisoformat(end)
    except ValueError as e:
        raise PrefsError("Absence: that date does not exist.") from e
    if last < first:
        raise PrefsError("Absence: the last day is before the first one.")
    if last < (today or date.today()):
        raise PrefsError("Absence: the last day is already past.")
    by_lower = {u.lower(): u for u in usernames}
    if delegate.lower() not in by_lower:
        raise PrefsError("Absence: choose a user as delegate.")
    if delegate.lower() == own.lower():
        raise PrefsError("Absence: the delegate must be somebody else.")
    return {"from": start, "to": end, "delegate": by_lower[delegate.lower()]}


def delegate_of(db, username, today=None, users=None, _hops=0):
    """The user who stands in for `username` today (following a chain of absences), or None."""
    today = (today or date.today()).isoformat()
    users = users if users is not None else {u["username"].lower(): u for u in db.users() if not u.get("disabled")}
    user = users.get((username or "").lower())
    if not user or _hops >= MAX_HOPS:
        return None
    absence = get(db, user["id"])["absence"]
    if not absence or not (absence["from"] <= today <= absence["to"]):
        return None
    target = users.get(absence["delegate"].lower())
    if not target:
        return None
    further = delegate_of(db, target["username"], date.fromisoformat(today), users, _hops + 1)
    return further or target["username"]


def apply_delegation(db, today=None):
    """Hand the open findings of the people who are away to their delegates. Return the number moved."""
    from pyfrc2g_web.services import remediation

    moved = 0
    users = {u["username"].lower(): u for u in db.users() if not u.get("disabled")}
    for item in db.remediations():
        if item["status"] not in remediation.ACTIVE or not item["assignee"]:
            continue
        target = delegate_of(db, item["assignee"], today, users)
        if target and target.lower() != item["assignee"].lower():
            away = item["assignee"]
            db.update_remediation(item["id"], assignee=target)
            db.add_remediation_comment(item["id"], "system", f"assigned to {target} ({away} is away)", "event")
            db.add_event("system", "remediation delegated",
                         f"{item['gateway']}: {item['check_name']} from {away} to {target}")
            try:
                from pyfrc2g_web.services import notices

                notices.notify(db, target, "assigned", f"{item['check_name']} on {item['gateway']} was handed to you "
                               f"while {away} is away", f"/remediation/{item['id']}", "system")
            except Exception:
                logging.exception("delegation notice")
            moved += 1
    return moved
