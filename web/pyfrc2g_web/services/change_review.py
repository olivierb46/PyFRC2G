"""
Validation of the rule changes: every change found by an analysis (rule added, modified or removed since the
previous analysis) is recorded as "pending" until somebody validates it, with an optional ticket and comment, or
rejects it (an unauthorised change to revert). The first analysis of a firewall is the baseline: nothing to
validate. Pending changes older than OVERDUE_DAYS are reminded once a day (audit event, and alert).
"""

OVERDUE_DAYS = 7
STATUSES = (("pending", "To validate"), ("approved", "Validated"), ("rejected", "Rejected (to revert)"))


def record(db, gateway, analysis_id, data):
    """Record the changes of a new analysis as pending. Return the number of new ones (0 on the first analysis)."""
    changes = data.get("changes")
    if not changes:
        return 0
    return db.add_change_reviews(gateway, analysis_id, changes)


def age_days(item, today=None):
    from datetime import date, datetime

    try:
        created = datetime.strptime(item["created"], "%Y-%m-%d %H:%M:%S").date()
    except (KeyError, TypeError, ValueError):
        return None
    return ((today or date.today()) - created).days


def is_overdue(item, today=None):
    days = age_days(item, today)
    return item.get("status") == "pending" and days is not None and days >= OVERDUE_DAYS


def counts(items):
    result = {key: 0 for key, _ in STATUSES}
    for item in items:
        result[item["status"]] = result.get(item["status"], 0) + 1
    result["overdue"] = sum(1 for item in items if is_overdue(item))
    return result


def remind(db):
    """Once a day (called by the scheduler): audit event when pending changes are overdue. Return the number."""
    overdue = [i for i in db.change_reviews("pending") if is_overdue(i)]
    names = sorted({i["gateway"] for i in overdue})
    key = "changes_overdue"
    stamp = f"{len(overdue)}:{','.join(names)}"
    if overdue and db.get_meta(key) != stamp:
        db.add_event("system", "changes waiting for validation",
                     f"{len(overdue)} rule change(s) pending for {OVERDUE_DAYS} days or more ({', '.join(names)})")
    db.set_meta(key, stamp)
    return len(overdue)
