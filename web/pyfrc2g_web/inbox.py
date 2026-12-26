"""
The in-app inbox (the bell of the menu): the events that wait for a person, unread since the user last looked. They
are the events of the log that mean "something to do or to know": changes to validate, accepted risks proposed or
about to expire, temporary rules past their end date, rules to review, overdue fixes, a failed report. A user who
has never opened it starts with nothing unread. Only for users who see every firewall: the events name firewalls.
"""

ACTIONS = ("changes to validate", "changes waiting for validation", "temporary rules expired",
           "accepted risk expiring", "accepted risk expired", "rules to review", "remediation overdue",
           "remediation assigned", "review due", "change outside window", "risk proposed", "risk renewal proposed",
           "baseline proposed",
           "suppression rule proposed", "risk rejected", "changes rejected", "report failed", "notification failed")

# Where an event leads: (endpoint, permission needed or None).
TARGETS = {
    "changes to validate": ("main.change_review", None), "changes waiting for validation": ("main.change_review", None),
    "changes rejected": ("main.change_review", None), "change outside window": ("main.change_review", None),
    "accepted risk expiring": ("admin.exceptions", "audit"), "accepted risk expired": ("admin.exceptions", "audit"),
    "risk proposed": ("admin.exceptions", "audit"), "risk renewal proposed": ("admin.exceptions", "audit"),
    "baseline proposed": ("admin.exceptions", "audit"), "suppression rule proposed": ("admin.exceptions", "audit"),
    "risk rejected": ("admin.exceptions", "audit"), "remediation overdue": ("main.remediation_list", None),
    "remediation assigned": ("main.remediation_list", None),
    "review due": ("main.review_plans", None),
    "report failed": ("admin.notifications", "manage"), "notification failed": ("admin.notifications", "manage"),
    "temporary rules expired": ("main.dashboard", None), "rules to review": ("main.dashboard", None),
}


def unread(db, user_id):
    """Number of inbox events newer than the last one the user has seen."""
    return db.inbox_count(ACTIONS, db.inbox_last(user_id))


def items(db, user_id, can, limit=100):
    """The latest inbox events, newest first: {id, time, action, detail, unread, endpoint}."""
    last = db.inbox_last(user_id)
    result = []
    for event in db.inbox_events(ACTIONS, limit):
        endpoint, needs = TARGETS.get(event["action"], (None, None))
        result.append({**event, "unread": event["id"] > last,
                       "endpoint": endpoint if endpoint and (needs is None or can(needs)) else None})
    return result
