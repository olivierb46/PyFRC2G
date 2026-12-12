"""
Periodic review plans: "review the rules of the DMZ every 90 days", with an owner and a due date. A plan belongs to
one firewall (or to all) and may name a zone. Marking it done moves the next review one period ahead; the daily task
raises an audit event (inbox, SIEM) when a review becomes due soon or overdue.
"""

from datetime import date, datetime, timedelta

PERIODS = ((30, "every month"), (90, "every 3 months"), (180, "every 6 months"), (365, "every year"))
MAX_PERIOD = 1500
SOON_DAYS = 14


def parse_day(text):
    try:
        return datetime.strptime(str(text or "").strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


def status(plan, today=None):
    """'overdue', 'soon' (within 14 days), 'ok' or 'paused', and the number of days left (negative = late)."""
    today = today or date.today()
    due = parse_day(plan["next_due"])
    if not plan.get("enabled", 1):
        return "paused", None
    if due is None:
        return "ok", None
    left = (due - today).days
    return ("overdue" if left < 0 else "soon" if left <= SOON_DAYS else "ok"), left


def next_after(done, period_days):
    return (done + timedelta(days=int(period_days))).isoformat()


def validate(form, names):
    """(values, error) of the creation form."""
    title = form.get("title", "").strip()[:120]
    gateway = form.get("firewall", "").strip()
    scope = form.get("scope", "").strip()[:64]
    owner = form.get("owner", "").strip()[:64]
    note = form.get("note", "").strip()[:500]
    try:
        period = int(form.get("period") or 0)
    except ValueError:
        period = 0
    due = parse_day(form.get("next_due")) or date.today() + timedelta(days=max(period, 0))
    if not title:
        return None, "Give the review a title."
    if gateway and gateway not in names:
        return None, "Choose one of the firewalls."
    if not 1 <= period <= MAX_PERIOD:
        return None, f"Period: from 1 to {MAX_PERIOD} days."
    return {"gateway": gateway, "scope": scope, "title": title, "owner": owner, "period": period,
            "next_due": due.isoformat(), "note": note}, ""


def visible(plan, names, known, restricted):
    """A plan is shown for a firewall the user sees; one whose firewall no longer exists, to users without scope."""
    if not plan["gateway"] or plan["gateway"] in names:
        return True
    return plan["gateway"] not in known and not restricted


def stats(plans, today=None):
    counts = {"overdue": 0, "soon": 0, "ok": 0, "paused": 0}
    for plan in plans:
        counts[status(plan, today)[0]] += 1
    return counts


def remind(db, today=None):
    """One audit event each time a plan becomes due soon or overdue. Return the number raised."""
    today = today or date.today()
    raised = 0
    known = {gw["name"] for gw in db.gateways()}
    for plan in db.review_plans():
        if plan["gateway"] and plan["gateway"] not in known:
            continue  # The firewall was deleted: nothing to review (the plan can still be deleted on the page).
        state, left = status(plan, today)
        if state not in ("soon", "overdue"):
            continue
        key = f"review_plan:{plan['id']}"
        mark = f"{state}:{plan['next_due']}"
        if db.get_meta(key) == mark:
            continue
        db.set_meta(key, mark)
        where = plan["gateway"] or "all firewalls"
        what = (f"was due on {plan['next_due']}" if state == "overdue" else f"is due on {plan['next_due']}")
        db.add_event("system", "review due", f"{plan['title']} ({where}{', ' + plan['scope'] if plan['scope'] else ''})"
                     f" {what} (owner: {plan['owner'] or 'nobody'})")
        raised += 1
    return raised
