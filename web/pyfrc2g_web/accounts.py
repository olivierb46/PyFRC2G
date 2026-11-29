"""
Review of the accounts: which ones have not been used for a long time, and may be disabled.

An account is inactive when its last sign-in (or, if it never signed in, its creation) is at least
`days` days old. A disabled account can no longer sign in, nor use a session or an API token.
"""

from datetime import datetime

_FORMAT = "%Y-%m-%d %H:%M:%S"


def idle_days(user, now=None):
    """Days since the last sign-in of the user (since creation if none); None when no date is known."""
    for key in ("last_login", "created"):
        try:
            then = datetime.strptime(user.get(key) or "", _FORMAT)
        except ValueError:
            continue
        return ((now or datetime.now()) - then).days
    return None


def inactive(users, days, now=None):
    """Return the enabled users idle for at least `days` days ({} when days is 0), as [(user, idle days)]."""
    if not days:
        return []
    found = []
    for user in users:
        idle = idle_days(user, now)
        if not user.get("disabled") and idle is not None and idle >= days:
            found.append((user, idle))
    return sorted(found, key=lambda item: -item[1])


def can_disable(user, users, current_id):
    """None when the account may be disabled, else the reason why not."""
    if user["id"] == current_id:
        return "You cannot disable your own account."
    others = [u for u in users if u["id"] != user["id"] and u["role"] == "admin" and not u.get("disabled")]
    if user["role"] == "admin" and not user.get("disabled") and not others:
        return "At least one enabled administrator is required."
    return None


