"""
Notices: what is addressed to one person, shown in their inbox next to the events: a mention (`@name`) in a comment,
a finding assigned to them, a request to recertify their rules. Unlike the events of the log, a notice reaches a
user limited to some firewalls too, but only about firewalls they may see.
"""

import json
import logging
import re

from markupsafe import Markup, escape

from pyfrc2g_web.services import firewall_access

MENTION = re.compile(r"(?<![\w.@-])@([A-Za-z0-9._-]{1,64})")
KINDS = {"mention": "Mention", "assigned": "Assigned to you", "recertify": "Recertification"}


def names_in(text):
    """The user names written as @name in a text (lower case, without the punctuation that ends a sentence)."""
    return {m.group(1).rstrip(".-_").lower() for m in MENTION.finditer(text or "")} - {""}


def mentioned(db, text, gateway, exclude=""):
    """The users named in the text who may see the firewall: [username]. `exclude` is the author."""
    wanted = names_in(text) - {exclude.lower()}
    for team, people in db.teams().items():  # @team tells its members
        if team.lower() in wanted:
            wanted |= {m.lower() for m in people}
    found = []
    for user in db.users():
        if (user["username"].lower() in wanted and not user.get("disabled")
                and gateway in firewall_access.visible_names(db, user)):
            found.append(user["username"])
    return found


def notify(db, username, kind, text, url, by="", gateway=""):
    """Leave a notice for the user (never one to oneself); also by e-mail when the user asked for it, and to the
    notification channels that follow notices."""
    if username and username.lower() != (by or "").lower():
        db.add_notice(username, kind, text[:300], url, by)
        try:
            _deliver(db, username, kind, text[:300], url, by, gateway)
        except Exception:  # A mail server that is down must never break what the person was doing.
            logging.getLogger("pyfrc2g.notices").exception("notice delivery")


def _deliver(db, username, kind, text, url, by, gateway):
    from pyfrc2g_web.services import notify as mailer
    from pyfrc2g_web.services import preferences

    notifier = getattr(db, "notifier", None)
    if notifier is None:
        return
    base = (notifier.cfg.get("base_url") or "").rstrip("/")
    link = f"{base}{url}" if base and url.startswith("/") else ""
    user = next((u for u in db.users() if u["username"].lower() == username.lower() and not u.get("disabled")), None)
    wanted = preferences.get(db, user["id"]) if user else None
    if wanted and wanted["notify_email"] and wanted["email"] and notifier.cfg["smtp"]:
        subject = mailer.clean(f"[PyFRC2G] {KINDS.get(kind, kind)}: {text}", 150)
        lines = [mailer.clean(text, 300)] + ([link] if link else [])
        channel = {"name": f"notice:{username}", "kind": "email", "target": json.dumps([wanted["email"]])}
        notifier.submit(channel, {"subject": subject, "lines": lines}, "notice")
    for channel in db.channels(enabled_only=True):
        if "notice" not in channel["events"] or channel["kind"] == "email" and not notifier.cfg["smtp"]:
            continue
        scope = channel.get("scope")
        if scope and not (gateway and gateway in scope.get("firewalls", [])):
            continue
        full = channel["detail"] == "full"
        subject = mailer.clean(f"[PyFRC2G] {KINDS.get(kind, kind)} for {username}", 150)
        lines = [mailer.clean(text, 300) if full else f"A {KINDS.get(kind, kind).lower()} was sent to {username}."]
        notifier.submit(channel, {"subject": subject, "lines": lines + ([link] if link and full else [])},
                        "notice")


def unread(db, user):
    return db.count_notices(user["username"])


def highlight(text):
    """The text as safe HTML with the @names marked (escaped first: only a name can be inside a tag)."""
    safe = str(escape(text or ""))
    return Markup(MENTION.sub(lambda m: f'<span class="mention">@{m.group(1)}</span>', safe))  # nosec B704

