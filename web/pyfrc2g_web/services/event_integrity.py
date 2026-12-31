"""
The event log is a hash chain: each event carries the SHA-256 of the previous event's hash and of its own fields.
Changing an event, removing one from the middle or inserting one breaks the chain from that point on; the hash of
the last event is kept in every signed export, so the removal of the latest events shows up too. Events written
before the chain was introduced have no hash: the chain starts at the first one that has.
"""

from pyfrc2g_web.models import event_hash


def verify(db, start_after=0, limit=None):
    """Walk the chain. Return {"ok", "checked", "legacy", "first_id", "last_id", "last_hash", "break": None or
    {"id", "reason"}}."""
    previous, checked, legacy, first, last_id, last_hash, broken = None, 0, 0, None, None, "", None
    for row in db.event_rows(start_after):
        if limit and checked + legacy >= limit:
            break
        if not row.get("hash"):
            legacy += 1
            if checked:  # An event without hash inside the chain: it was inserted or rewritten.
                broken = broken or {"id": row["id"], "reason": "an event without hash inside the chain"}
            continue
        if first is None:
            first = row["id"]
            previous = row.get("prev_hash") or ""
        elif (row.get("prev_hash") or "") != previous:
            broken = broken or {"id": row["id"], "reason": "an event is missing or was replaced before this one"}
        expected = event_hash(row.get("prev_hash") or "", row["time"], row["username"], row["action"], row["detail"])
        if expected != row["hash"]:
            broken = broken or {"id": row["id"], "reason": "the content of this event was changed"}
        previous = row["hash"]
        checked += 1
        last_id, last_hash = row["id"], row["hash"]
    return {"ok": broken is None, "checked": checked, "legacy": legacy, "first_id": first, "last_id": last_id,
            "last_hash": last_hash, "break": broken}


def check_rows(rows):
    """Check the chain inside a list of events (dicts with id, time, username, action, detail, prev_hash, hash) in
    order. Return a list of problems (empty when it holds)."""
    problems, previous = [], None
    for row in rows:
        if not row.get("hash"):
            continue
        if not all(isinstance(row.get(k), str) for k in ("time", "username", "action", "detail")):
            problems.append(f"event {row.get('id')}: a field is missing or damaged")
            previous = row["hash"]
            continue
        if event_hash(row.get("prev_hash") or "", row["time"], row["username"], row["action"],
                      row["detail"]) != row["hash"]:
            problems.append(f"event {row['id']}: its content does not match its hash")
        if previous is not None and (row.get("prev_hash") or "") != previous:
            problems.append(f"event {row['id']}: not chained to the event before it")
        previous = row["hash"]
    return problems
