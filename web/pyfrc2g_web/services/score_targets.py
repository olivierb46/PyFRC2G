"""
Score targets: the risk score a site or an environment must stay under ("production: 30"). A firewall is judged by
the most specific target that applies to it: its site, else its environment, else the target for all firewalls.
Over the target = a breach: it shows on the dashboard, in the "to do" list and in the weekly digest.
"""

from datetime import date

KINDS = (("all", "All the firewalls"), ("environment", "Environment"), ("site", "Site"))
MAX_ROWS = 50


class TargetError(ValueError):
    pass


def parse(kinds, names, values, deadlines=None):
    """Validate the rows of the form (parallel lists; `deadlines` is optional: the date by which the target must be
    reached). Return [{"kind", "name", "target", "by"}]; empty rows are skipped. Raise TargetError."""
    rows, seen = [], set()
    deadlines = list(deadlines or []) + [""] * len(kinds)
    for kind, name, value, by in zip(kinds, names, values, deadlines):
        name, value, by = (name or "").strip()[:64], (value or "").strip(), (by or "").strip()
        if not name and not value and kind != "all":
            continue
        if kind not in dict(KINDS):
            raise TargetError("Choose what the target applies to.")
        if kind == "all":
            name = ""
        elif not name:
            raise TargetError("Name the site or the environment of each target.")
        try:
            target = int(value)
        except ValueError as e:
            if not value and kind == "all":
                continue  # The "all" row left empty: no default target.
            raise TargetError(f"The target of {name or 'all firewalls'} must be a number from 0 to 100.") from e
        if not 0 <= target <= 100:
            raise TargetError(f"The target of {name or 'all firewalls'} must be between 0 and 100.")
        if (kind, name.lower()) in seen:
            raise TargetError(f"Two targets for {name or 'all firewalls'}.")
        seen.add((kind, name.lower()))
        if by:
            try:
                date.fromisoformat(by)
            except ValueError as e:
                raise TargetError(f"The deadline of {name or 'all firewalls'} must be a date (YYYY-MM-DD).") from e
        rows.append({"kind": kind, "name": name, "target": target, "by": by})
    return rows[:MAX_ROWS]


def effective_rule(gateway, rules):
    """The rule that applies to a firewall (its site, else its environment, else all), or None."""
    for kind, key in (("site", "site"), ("environment", "environment"), ("all", None)):
        for rule in rules or []:
            if rule["kind"] != kind:
                continue
            if kind == "all" or (gateway.get(key) or "").lower() == rule["name"].lower():
                return rule
    return None


def effective(gateway, rules):
    """(target, why) for a firewall: its site, else its environment, else all; (None, "") when none applies."""
    rule = effective_rule(gateway, rules)
    if rule is None:
        return None, ""
    return rule["target"], ("all firewalls" if rule["kind"] == "all" else f"{rule['kind']} {rule['name']}")


def trajectory(rule, score, history, today=None):
    """Where a firewall stands against the deadline of its target: {"by", "days_left", "state", "pace", "needed"}
    or None when the target has no deadline. State: reached, on_track, late, missed, unknown. Pace and needed are
    points per week: what the score lost over the last 30 days, and what it must lose to arrive in time."""
    by = (rule or {}).get("by")
    if not by or score is None:
        return None
    today = today or date.today()
    left = (date.fromisoformat(by) - today).days
    out = {"by": by, "days_left": left, "pace": None, "needed": None}
    if score <= rule["target"]:
        return {**out, "state": "reached"}
    if left < 0:
        return {**out, "state": "missed"}
    needed = (score - rule["target"]) / max(left, 1) * 7
    out["needed"] = round(needed, 1)
    points = [(date.fromisoformat(h["date"][:10]), h["score"]) for h in history or [] if h.get("date")]
    points = [p for p in points if (today - p[0]).days <= 30]
    if len(points) < 2 or points[-1][0] == points[0][0]:
        return {**out, "state": "unknown"}
    pace = (points[0][1] - points[-1][1]) / max((points[-1][0] - points[0][0]).days, 1) * 7
    out["pace"] = round(pace, 1)
    return {**out, "state": "on_track" if pace >= needed else "late"}


def evaluate(gateways, rules, history_of=None, today=None):
    """[{"name", "score", "target", "why", "over", "margin", "site", "environment", "by", "trajectory"}] for the
    firewalls that have a target and a score, the largest breach first. `history_of(gateway)` gives the score
    history used for the trajectory."""
    rows = []
    for gw in gateways:
        rule = effective_rule(gw, rules)
        if rule is None or gw.get("score") is None:
            continue
        target, why = effective(gw, rules)
        rows.append({"name": gw["name"], "score": gw["score"], "target": target, "why": why,
                     "over": gw["score"] > target, "margin": gw["score"] - target,
                     "site": gw.get("site") or "", "environment": gw.get("environment") or "",
                     "by": rule.get("by") or "",
                     "trajectory": trajectory(rule, gw["score"], history_of(gw) if history_of else None, today)})
    rows.sort(key=lambda r: -r["margin"])
    return rows


def breaches(gateways, rules):
    return [r for r in evaluate(gateways, rules) if r["over"]]
