"""
History of the rules of a firewall: when each rule appeared, when it last changed, when it went away. It is kept
(table rule_history, and the events of each rule) after the old analyses are pruned. It is written after every
analysis; for the analyses stored before this existed, it is rebuilt once from them (backfill), oldest first.
"""

import hashlib

from pyfrc2g.analysis.exceptions import rule_key

FIELDS = ("GATEWAY", "ACTION", "SOURCE", "DESTINATION", "PROTOCOL", "PORT", "COMMENT", "DISABLED", "DIRECTION",
          "IP VERSION")


def key_of(rule):
    """The key of a rule (the same as the notes and the accepted risks: its id, else its text)."""
    return rule_key(rule) or "content:" + hashlib.sha1(
        "\x1f".join(str(rule.get(f) or "") for f in FIELDS).encode(), usedforsecurity=False).hexdigest()[:16]


def _content(rule):
    return {field: str(rule.get(field) or "") for field in FIELDS}


def _hash(content):
    return hashlib.sha1("\x1f".join(content[f] for f in FIELDS).encode(), usedforsecurity=False).hexdigest()


def _diff(old, new):
    return "; ".join(f"{field}: {old.get(field) or '-'} -> {new.get(field) or '-'}" for field in FIELDS
                     if (old.get(field) or "") != (new.get(field) or ""))


def record(db, gateway, analysis_id, data, when):
    """Update the history with the rules of one analysis. Return the number of events written."""
    known = db.rule_history(gateway)
    first = not known
    rows, events, seen = [], [], set()
    for rule in data.get("rules") or []:
        key = key_of(rule)
        if key in seen:
            continue
        seen.add(key)
        content = _content(rule)
        digest = _hash(content)
        old = known.get(key)
        if old is None:
            rows.append({"rule_key": key, "first_seen": when, "last_seen": when, "last_changed": when,
                         "content_hash": digest, "content": content, "changes": 0, "removed": None})
            if not first:
                events.append((key, when, "added", analysis_id, f"{content['ACTION']} {content['SOURCE']} -> "
                                                                f"{content['DESTINATION']}"))
        elif old["content_hash"] != digest:
            rows.append(dict(old, last_seen=when, last_changed=when, content_hash=digest, content=content,
                             changes=old["changes"] + 1, removed=None))
            events.append((key, when, "modified", analysis_id, _diff(old["content"], content)))
        else:
            if old["removed"]:
                events.append((key, when, "back", analysis_id, "the rule is back"))
            rows.append(dict(old, last_seen=when, removed=None))
    for key, old in known.items():
        if key not in seen and not old["removed"]:
            rows.append(dict(old, removed=when))
            events.append((key, when, "removed", analysis_id, ""))
    db.save_rule_history(gateway, rows, events)
    return len(events)


def backfill(db, gateway):
    """Rebuild the history of a firewall from the analyses it still has (oldest first)."""
    gw = next((g for g in db.gateways() if g["name"] == gateway), None)
    if gw is None:
        return 0
    db.delete_rule_history(gateway)
    count = 0
    for item in reversed(db.analyses(gw["id"])):
        analysis = db.analysis(item["id"])
        count += record(db, gateway, analysis["id"], analysis["data"], analysis["created"])
    db.set_meta(f"rule_history:{gateway}", "1")
    return count


def ensure(db, gateway):
    """The history of a firewall, rebuilt from its analyses the first time."""
    if db.get_meta(f"rule_history:{gateway}") != "1":
        backfill(db, gateway)
    return db.rule_history(gateway)


def update(db, gateway, analysis_id, data, when):
    """After a new analysis: rebuild (first time) or add to the history."""
    if db.get_meta(f"rule_history:{gateway}") != "1":
        backfill(db, gateway)
    else:
        record(db, gateway, analysis_id, data, when)
