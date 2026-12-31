"""
What needs a person's attention, for the dashboard: pending rule changes, accepted risks to approve or about to
expire, overdue fixes, temporary rules past their end date, manual compliance controls to attest, a failed analysis
and API firewalls not analysed for too long. Only counts of what the user may see; each item says where to go.
"""

from datetime import date, datetime, timedelta

LEVELS = {"high": 0, "medium": 1, "info": 2}


def _item(level, count, label, endpoint, **args):
    return {"level": level, "count": count, "label": label, "endpoint": endpoint, "args": args}


def collect(db, gateways, runs, *, unrestricted, can_audit, can_approve, can_attest, reminder_days=14, today=None,
            username=None):
    """Return the items (most urgent first). `gateways` are the firewalls the user may see, `runs` the latest runs."""
    from pyfrc2g_web.services import accepted_risks, change_review, compliance, remediation

    today = today or date.today()
    names = {gw["name"] for gw in gateways}
    items = []

    pending = db.change_reviews("pending", names)
    if pending:
        late = sum(1 for p in pending if change_review.is_overdue(p))
        items.append(_item("high" if late else "medium", len(pending),
                           "rule changes to validate" + (f" ({late} overdue)" if late else ""), "main.change_review"))

    if unrestricted and can_audit:
        listed = db.exceptions()
        waiting = [e for e in listed if e["status"] == "pending"]
        if waiting and can_approve:
            items.append(_item("medium", len(waiting), "accepted risks waiting for approval", "admin.exceptions"))
        today_text = today.isoformat()
        expired = [e for e in listed if e["status"] == "approved" and e.get("expires") and e["expires"] < today_text
                   and accepted_risks.renewable(e, listed)]
        soon = accepted_risks.expiring(listed, reminder_days, today)
        if expired:
            items.append(_item("medium", len(expired), "accepted risks expired, to renew or remove",
                               "admin.exceptions"))
        if soon:
            items.append(_item("info", len(soon), f"accepted risks expiring within {reminder_days} days",
                               "admin.exceptions"))

    tracked = db.remediations(names)
    late_fixes = [i for i in tracked if remediation.is_overdue(i, today)]
    if late_fixes:
        items.append(_item("high", len(late_fixes), "overdue fixes", "main.remediation_list"))
    if username:
        from pyfrc2g_web.services import teams

        wanted = teams.mine(db, username)
        mine = [i for i in tracked if i["status"] in remediation.ACTIVE and (i["assignee"] or "").lower() in wanted]
        if mine:
            items.append(_item("medium", len(mine), "findings assigned to you", "main.remediation_list",
                               assignee="me"))

    from pyfrc2g_web.services import review_plans

    due_reviews = [p for p in db.review_plans() if (not p["gateway"] or p["gateway"] in names)
                   and review_plans.status(p, today)[0] in ("overdue", "soon")]
    if due_reviews:
        late = sum(1 for p in due_reviews if review_plans.status(p, today)[0] == "overdue")
        items.append(_item("high" if late else "info", len(due_reviews), "periodic reviews due",
                           "main.review_plans"))

    from pyfrc2g_web.services import score_targets

    over = score_targets.breaches(gateways, db.settings().get("score_targets"))
    if over:
        items.append(_item("high", len(over), "firewalls over their score target", "main.dashboard", _anchor="targets"))

    ended = {}
    for gw in gateways:
        count = sum(1 for note in db.rule_notes(gw["name"]).values()
                    if note.get("expires") and note["expires"] < today.isoformat())
        if count:
            ended[gw["name"]] = count
    if ended:
        first = next(iter(ended))
        items.append(_item("medium", sum(ended.values()), "temporary rules past their end date",
                           "main.review_rules", name=first, status="temporary"))

    if unrestricted and can_attest:
        settings, attestations = db.settings(), db.attestations()
        missing = 0
        for framework in compliance.catalogue(settings):
            if not framework["enabled"]:
                continue
            missing += sum(1 for c in framework["controls"] if c["manual"] and compliance.attestation_state(
                attestations.get((framework["name"], c["id"])), today) in ("missing", "expired"))
        if missing:
            items.append(_item("info", missing, "manual compliance controls to attest", "main.compliance"))

    if runs and runs[0].get("status") == "failed":
        items.append(_item("high", 1, "the last analysis failed", "main.run", run_id=runs[0]["id"]))

    hours = int(db.settings().get("notify_stale_hours") or 0)
    if hours:
        limit = datetime.now() - timedelta(hours=hours)
        stale = 0
        for gw in gateways:
            if gw.get("kind") != "api":
                continue
            try:
                if datetime.strptime(gw.get("updated") or "", "%Y-%m-%d %H:%M:%S") < limit:
                    stale += 1
            except ValueError:
                continue
        if stale:
            items.append(_item("medium", stale, f"API firewalls not analysed for {hours} hours", "main.runs"))

    return sorted(items, key=lambda i: LEVELS[i["level"]])
