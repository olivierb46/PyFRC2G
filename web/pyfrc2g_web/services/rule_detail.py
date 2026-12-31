"""Everything known about one rule of a firewall, for the detail panel: its fields, findings, traffic, notes, history,
change reviews, fixes in progress and accepted risks. Read from what is stored; nothing is computed again."""

from pyfrc2g_web.services import rule_history


def find_rule(data, key):
    """The rule of an analysis with this key (None if absent)."""
    return next((r for r in data.get("rules") or [] if rule_history.key_of(r) == key), None)


def _same_place(item, rule):
    return (item.get("GATEWAY") == rule.get("GATEWAY") and str(item.get("RULE ORDER")) == str(rule.get("RULE ORDER")))


def build(db, gateway, data, key):
    """Return the detail of the rule `key` of the analysis `data` (the accepted risks applied), or None."""
    rule = find_rule(data, key)
    name = gateway["name"]
    history = rule_history.ensure(db, name).get(key)
    if rule is None and history is None:
        return None
    findings = [f for f in data.get("audit") or [] if rule and _same_place(f, rule)]
    accepted = [f for f in data.get("accepted") or [] if rule and _same_place(f, rule)]
    hits = next((h for h in data.get("hits") or [] if rule and (
        (h.get("RULE ID") and h.get("RULE ID") == rule.get("RULE ID")) or _same_place(h, rule))), None)
    checks = {f["CHECK"] for f in findings + accepted}
    exceptions = [e for e in db.exceptions() if e.get("gateway") in (None, name) and e["status"] != "rejected"
                  and (e.get("rule_key") == key or (e["rule_key"] in (None, "") and e["check_name"] in checks))
                  and e.get("keys") is None and not e.get("pattern")]
    return {"key": key, "rule": rule, "present": rule is not None, "findings": findings, "accepted": accepted,
            "hits": hits, "notes": db.rule_notes(name).get(key) or {}, "history": history,
            "events": db.rule_events(name, key),
            "reviews": [r for r in db.change_reviews(None, {name}) if r["rule_key"] == key][:10],
            "fixes": [i for i in db.remediations([name]) if i["rule_key"] == key],
            "exceptions": exceptions}
