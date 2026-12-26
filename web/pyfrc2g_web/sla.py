"""
Time limits to fix a finding, by severity ("critical: 7 days"). The limit is proposed as the due date when a finding
is assigned without one, and measured on the tracked findings: fixed within the limit, fixed late, still open past
the limit. 0 = no limit for that severity.
"""

from datetime import date, datetime, timedelta

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
DEFAULTS = {"CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 0}
MAX_DAYS = 730


def days(settings, severity):
    """The limit in days for a severity (0 = none)."""
    table = settings.get("sla_days") or DEFAULTS
    try:
        return max(0, int(table.get((severity or "").upper(), DEFAULTS.get((severity or "").upper(), 0))))
    except (TypeError, ValueError):
        return 0


def parse(form):
    """{"CRITICAL": n, ...} from the fields sla_critical... of a form. Raise ValueError."""
    table = {}
    for severity in SEVERITIES:
        raw = (form.get(f"sla_{severity.lower()}") or "").strip()
        try:
            value = int(raw) if raw else 0
        except ValueError as e:
            raise ValueError(f"Time limit of {severity.lower()} findings: a number of days.") from e
        if not 0 <= value <= MAX_DAYS:
            raise ValueError(f"Time limit of {severity.lower()} findings: 0 to {MAX_DAYS} days.")
        table[severity] = value
    return table


def default_due(settings, severity, today=None):
    """The date (YYYY-MM-DD) a finding of this severity should be fixed by, or "" when there is no limit."""
    limit = days(settings, severity)
    return ((today or date.today()) + timedelta(days=limit)).isoformat() if limit else ""


def _day(text):
    try:
        return datetime.strptime(text, "%Y-%m-%d %H:%M:%S").date()
    except (TypeError, ValueError):
        return None


def report(items, settings, today=None):
    """Per severity {"limit", "fixed_in_time", "fixed_late", "open_in_time", "open_late", "rate"} and the total
    "rate" (% fixed in time among what is fixed or late). Only severities with a limit are measured."""
    today = today or date.today()
    rows, in_time, late = [], 0, 0
    for severity in SEVERITIES:
        limit = days(settings, severity)
        if not limit:
            continue
        row = {"severity": severity, "limit": limit, "fixed_in_time": 0, "fixed_late": 0, "open_in_time": 0,
               "open_late": 0}
        for item in items:
            start = _day(item.get("created"))
            if (item.get("severity") or "").upper() != severity or start is None:
                continue
            deadline = start + timedelta(days=limit)
            if item["status"] == "fixed":
                end = _day(item.get("fixed")) or today
                row["fixed_in_time" if end <= deadline else "fixed_late"] += 1
            elif item["status"] in ("open", "in_progress", "reopened"):
                row["open_late" if today > deadline else "open_in_time"] += 1
        judged = row["fixed_in_time"] + row["fixed_late"] + row["open_late"]
        row["rate"] = round(100 * row["fixed_in_time"] / judged) if judged else None
        in_time += row["fixed_in_time"]
        late += row["fixed_late"] + row["open_late"]
        rows.append(row)
    return {"rows": rows, "rate": round(100 * in_time / (in_time + late)) if in_time + late else None,
            "late": sum(r["open_late"] for r in rows)}


def lines(items, settings, today=None):
    """The lines of the digest about the time limits (empty when none is set or nothing is tracked)."""
    result = report(items, settings, today)
    if not result["rows"] or result["rate"] is None:
        return []
    out = [f"Time limits: {result['rate']}% of the findings fixed within their limit"
           + (f", {result['late']} still open past it" if result["late"] else "")]
    for r in result["rows"]:
        if r["rate"] is not None:
            out.append(f"  {r['severity'].title()} ({r['limit']} days): {r['rate']}% "
                       f"({r['fixed_in_time']} in time, {r['fixed_late']} late, {r['open_late']} open past the limit)")
    return out
