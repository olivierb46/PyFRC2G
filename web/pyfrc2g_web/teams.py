"""
Teams: a named group of users. A finding can be assigned to a team ("team:ops"); every member is told, sees the
finding in their "assigned to you" list, and a mention of the team (@ops) tells the members.
"""

import re

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,31}$")
PREFIX = "team:"


class TeamError(ValueError):
    pass


def check_name(name, usernames):
    name = (name or "").strip()
    if not NAME.match(name):
        raise TeamError("A team name has 2 to 32 letters, digits, dots, dashes or underscores.")
    if name.lower() in {u.lower() for u in usernames}:
        raise TeamError("A user already has that name: a team needs its own.")
    return name


def label(name):
    return PREFIX + name


def normalise(db, text):
    """What to store for an assignee typed by a person: "team:NAME" when it names a team (and no user), else the
    text as it is."""
    text = (text or "").strip()
    if text.lower().startswith(PREFIX):
        text = text[len(PREFIX):]
        for name in db.teams():
            if name.lower() == text.lower():
                return label(name)
        return PREFIX + text
    if text and text.lower() not in {u["username"].lower() for u in db.users()}:
        for name in db.teams():
            if name.lower() == text.lower():
                return label(name)
    return text


def members(db, assignee):
    """The user names an assignee stands for: the user itself, or the members of the team (disabled accounts out)."""
    assignee = (assignee or "").strip()
    active = {u["username"].lower(): u["username"] for u in db.users() if not u.get("disabled")}
    if assignee.lower().startswith(PREFIX) or (assignee and assignee.lower() not in active
                                               and assignee.lower() in {t.lower() for t in db.teams()}):
        wanted = assignee[len(PREFIX):].lower() if assignee.lower().startswith(PREFIX) else assignee.lower()
        for name, users in db.teams().items():
            if name.lower() == wanted:
                return [active[m.lower()] for m in users if m.lower() in active]
        return []
    return [active[assignee.lower()]] if assignee.lower() in active else []


def mine(db, username):
    """The assignee values that are "me": the user name and the teams the user belongs to (lower case)."""
    teams_ = db.user_teams(username)
    return {username.lower()} | {label(t).lower() for t in teams_} | {t.lower() for t in teams_}
