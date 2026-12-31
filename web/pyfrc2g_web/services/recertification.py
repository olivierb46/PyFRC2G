"""
Recertification of rules: the owner of a rule is asked to say whether it is still needed. A request is made for the
rules that were never reviewed or whose review is overdue (the review period of the settings, 12 months by default),
for the owner named in the note of the rule, else the owner of the firewall. The owner keeps the rule (it counts as
reviewed today) or asks for its removal (the people who run the firewall see the request; the analyses tell when the
rule is gone). The owner is told through a notice in their inbox when their name is a user name.
"""

from datetime import date, datetime

from pyfrc2g.analysis.exceptions import rule_key

from pyfrc2g_web.services import rule_ownership, teams

DEFAULT_MONTHS = 12
STATUSES = (("pending", "To do"), ("keep", "Kept"), ("remove", "Removal requested"), ("removed", "Rule gone"))


def months(settings):
    try:
        return int(settings.get("review_months") or 0) or DEFAULT_MONTHS
    except (TypeError, ValueError):
        return DEFAULT_MONTHS


def _text(rule):
    return (f"{rule.get('ACTION', '')} {rule.get('SOURCE', '')} -> {rule.get('DESTINATION', '')} "
            f"{rule.get('PROTOCOL', '')} {rule.get('PORT', '')} {rule.get('COMMENT', '')}").strip()[:400]


def candidates(data, notes, firewall_owner, months_):
    """The rules to recertify: [{"key", "rule", "owner", "text"}] and the number of rules left out for lack of owner."""
    found, nobody = [], 0
    for row in rule_ownership.rows(data, notes, months_):
        if row["status"] not in ("never", "overdue") or row["temp"] == "expired":
            continue
        owner = (row["note"].get("owner") or firewall_owner or "").strip()
        if not owner:
            nobody += 1
            continue
        found.append({"key": row["key"], "rule": row["rule"], "owner": owner, "text": _text(row["rule"])})
    return found, nobody


def request_campaign(db, items, username, notices, url):
    """
    Ask the owners to recertify the rules of the firewalls in `items` ([{"gateway", "data"}], see exports.collect).
    Return {"created", "firewalls", "owners": {owner: count}, "nobody", "unknown": [owners that are not users]}.
    """
    from pyfrc2g_web.services import firewall_access

    users = {u["username"].lower(): u for u in db.users() if not u.get("disabled")}
    period, summary = months(db.settings()), {"created": 0, "owners": {}, "nobody": 0, "firewalls": 0}
    for item in items:
        data, gw = item["data"], item["gateway"]
        if not data:
            continue
        found, nobody = candidates(data, db.rule_notes(gw["name"]), gw.get("owner") or "", period)
        summary["nobody"] += nobody
        made = 0
        for c in found:
            if db.add_recertification(gw["name"], c["key"], c["text"], c["owner"], username):
                made += 1
                summary["owners"][c["owner"]] = summary["owners"].get(c["owner"], 0) + 1
        summary["created"] += made
        summary["firewalls"] += 1 if made else 0
    summary["unknown"] = sorted(o for o in summary["owners"] if not teams.members(db, o))
    for owner, count in summary["owners"].items():
        for name in teams.members(db, owner):
            user = users.get(name.lower())
            if user:
                visible = firewall_access.visible_names(db, user)
                mine = db.recertifications(visible, "pending", owner)
                notices.notify(db, user["username"], "recertify",
                               f"{count} rule(s) to recertify: say whether you still need them "
                               f"({len(mine)} waiting in all)", url, username)
    return summary


def remind(db, username, notices, url, owner_filter=""):
    """Tell again the owners who still have requests waiting. Return the number of people told."""
    waiting = {}
    for r in db.recertifications(status="pending"):
        if owner_filter and r["owner"].lower() != owner_filter.lower():
            continue
        waiting[r["owner"]] = waiting.get(r["owner"], 0) + 1
    told = 0
    for owner, count in waiting.items():
        for name in teams.members(db, owner):
            notices.notify(db, name, "recertify", f"Reminder: {count} rule(s) wait for your recertification", url,
                           username)
            told += 1
    return told


def _age(item, today):
    try:
        return (today - datetime.strptime(item["requested"][:10], "%Y-%m-%d").date()).days
    except (TypeError, ValueError):
        return 0


def auto_remind(db, notices, url, today=None):
    """Every day: remind the owners whose request has waited `recert_remind_days` days (again after as many),
    and, after `recert_escalate_days` days, tell the people who run the firewall once. Return (reminded, escalated)."""
    from pyfrc2g_web.services import firewall_access

    today = today or date.today()
    settings = db.settings()
    every = int(settings.get("recert_remind_days") or 0)
    escalate = int(settings.get("recert_escalate_days") or 0)
    reminded = escalated = 0
    operators = [u for u in db.users() if not u.get("disabled") and u["role"] in ("admin", "operator")]
    per_owner, per_firewall = {}, {}
    for item in db.recertifications(status="pending"):
        age = _age(item, today)
        if every and age >= every:
            last = db.get_meta(f"recert_reminded:{item['id']}")
            if not last or (today - date.fromisoformat(last)).days >= every:
                db.set_meta(f"recert_reminded:{item['id']}", today.isoformat())
                per_owner[item["owner"]] = per_owner.get(item["owner"], 0) + 1
        if escalate and age >= escalate and not db.get_meta(f"recert_escalated:{item['id']}"):
            db.set_meta(f"recert_escalated:{item['id']}", today.isoformat())
            per_firewall.setdefault(item["gateway"], []).append(item)
    for owner, count in per_owner.items():
        for name in teams.members(db, owner):
            notices.notify(db, name, "recertify", f"Reminder: {count} rule(s) have waited for your recertification "
                           f"for {every} days or more", url, "system")
            reminded += 1
    for gateway, found in per_firewall.items():
        owners = sorted({i["owner"] for i in found})
        for user in operators:
            if gateway in firewall_access.visible_names(db, user):
                notices.notify(db, user["username"], "recertify",
                               f"{len(found)} rule(s) of {gateway} still wait for their owner "
                               f"({', '.join(owners[:4])}) after {escalate} days", url, "system", gateway)
                escalated += 1
        db.add_event("system", "recertification escalated", f"{gateway}: {len(found)} rule(s) after {escalate} days")
    return reminded, escalated


def refresh(db, names, latest):
    """Mark as 'removed' the pending or 'remove' requests whose rule is no longer in the latest analysis.
    `latest(name)` returns the data of the latest analysis of a firewall (or None)."""
    wanted = [r for r in db.recertifications(names) if r["status"] in ("pending", "remove")]
    present = {}
    for r in wanted:
        if r["gateway"] not in present:
            data = latest(r["gateway"])
            present[r["gateway"]] = None if data is None else {rule_key(x) for x in data.get("rules") or []}
        keys = present[r["gateway"]]
        if keys is not None and r["rule_key"] not in keys:
            db.decide_recertification(r["id"], "removed", "system", r["comment"] or "")


def decide(db, item, decision, username, comment, notices, url):
    """The owner keeps the rule or asks for its removal. A kept rule counts as reviewed today."""
    comment = (comment or "").strip()[:500]
    if decision == "keep":
        db.save_rule_notes(item["gateway"], [item["rule_key"]], username, reviewed=True)
        db.decide_recertification(item["id"], "keep", username, comment)
    else:
        db.decide_recertification(item["id"], "remove", username, comment)
        if item.get("requested_by"):
            notices.notify(db, item["requested_by"], "recertify",
                           f"{username} asks to remove a rule of {item['gateway']}: {item['rule'][:100]}", url,
                           username)


def counts(items):
    out = {key: 0 for key, _ in STATUSES}
    for i in items:
        out[i["status"]] = out.get(i["status"], 0) + 1
    return out
