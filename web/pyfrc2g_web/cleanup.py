"""
Cleanup plan of a firewall: the findings about rules that can usually be removed or tidied (unused, shadowed,
redundant, disabled...), grouped by category, with the risk score the firewall would get without them. Two more
lists complete it (the objects too: aliases that no rule uses, and duplicates):

- the temporary rules (rule review) whose end date has passed: they must be removed;
- the broad "pass" rules (a side and the port open to anything) with the traffic counters of the firewall: a rule
  with little traffic is a candidate to be tightened or removed; one with a lot of traffic should be logged for a
  while, then replaced by the flows actually seen. Counters give volumes, not addresses: the explicit rules
  come from the logs of the firewall.
"""

import csv
import io

from pyfrc2g.analysis import risk

from pyfrc2g_web import csvsafe

# check -> (label, advice)
CATEGORIES = {
    "UNUSED": ("Unused rule", "No traffic during the observation period: confirm with the owner, then remove."),
    "NO_RECENT_TRAFFIC": ("No recent traffic", "Traffic seen before but not recently: review, disable, then remove."),
    "SHADOWED": ("Shadowed rule", "An earlier rule always decides first, so this rule is never reached: remove it."),
    "REDUNDANT": ("Redundant rule", "An earlier rule already does the same: remove it."),
    "PARTIAL_OVERLAP": ("Partial overlap", "Part of the traffic is decided earlier by a rule with another action: "
                                             "review the order."),
    "DISABLED": ("Disabled rule", "Disabled but still in the configuration: remove it if no longer needed."),
    "FILTER_NO_NAT": ("Rule without NAT", "Pass rule from the Internet to a private address with no port forward: "
                                           "add the forward, or remove the rule."),
    "NO_DESCRIPTION": ("No description", "Document the purpose and the owner of the rule."),
}
FIELDS = ["CATEGORY", "CHECK", "SEVERITY", "GATEWAY", "RULE ORDER", "RULE", "ADVICE", "DETAIL"]
LOW_PACKETS = 1000  # At most this many packets seen: little traffic.
_ANY = {"", "any", "*", "all"}
TIGHTEN_ADVICE = {
    "low": "Broad rule with little traffic: find who uses it, replace it by explicit rules or remove it.",
    "high": "Broad rule with a lot of traffic: enable logging on it for a while, then replace it by the flows seen.",
}


def _is_any(value):
    return str(value or "").strip().lower() in _ANY


def _number(value):
    try:
        return int(float(str(value).replace(",", "").strip() or 0))
    except ValueError:
        return 0


def tighten(data, low=LOW_PACKETS):
    """
    Broad "pass" rules (source or destination any, and any port) with the traffic counters of the analysis.
    Return {"available": whether the analysis has counters, "items": [...]} (rules without any traffic are left to
    the UNUSED finding).
    """
    hits = data.get("hits") or []
    if not hits:
        return {"available": False, "items": []}
    by_id = {(h.get("RULE ID") or "").strip(): h for h in hits if (h.get("RULE ID") or "").strip()}
    by_place = {(h.get("GATEWAY"), str(h.get("RULE ORDER"))): h for h in hits}
    items = []
    for rule in data.get("rules") or []:
        if str(rule.get("ACTION") or "").lower() != "pass" or str(rule.get("DISABLED") or "") in ("True", "1") \
                or str(rule.get("AUTOMATIC") or "") in ("True", "1"):
            continue
        if not ((_is_any(rule.get("SOURCE")) or _is_any(rule.get("DESTINATION"))) and _is_any(rule.get("PORT"))):
            continue
        counters = by_id.get((rule.get("RULE ID") or "").strip()) or by_place.get(
            (rule.get("GATEWAY"), str(rule.get("RULE ORDER"))))
        packets = _number((counters or {}).get("PACKETS"))
        if counters is None or packets == 0:
            continue
        tier = "low" if packets <= low else "high"
        items.append({"tier": tier, "GATEWAY": rule.get("GATEWAY"), "RULE ORDER": rule.get("RULE ORDER"),
                      "RULE": f"{rule.get('SOURCE', '')} -> {rule.get('DESTINATION', '')} "
                              f"{rule.get('PROTOCOL', '')} {rule.get('PORT', '')} {rule.get('COMMENT', '')}".strip(),
                      "PACKETS": packets, "BYTES": _number(counters.get("BYTES")),
                      "STATES": _number(counters.get("STATES")),
                      "LAST SEEN": counters.get("LAST TRAFFIC SEEN") or "", "ADVICE": TIGHTEN_ADVICE[tier]})
    items.sort(key=lambda i: (i["tier"] != "low", i["PACKETS"]))
    return {"available": True, "items": items}


def objects(data):
    """Aliases / objects to tidy: {"available", "unused": [...], "empty": [...], "duplicates": [...]}."""
    rows = data.get("objects")
    if rows is None:
        return {"available": False, "unused": [], "empty": [], "duplicates": []}
    return {"available": True,
            "unused": [r for r in rows if r.get("STATUS") == "unused"],
            "empty": [r for r in rows if r.get("STATUS") == "empty"],
            "duplicates": [r for r in rows if r.get("DUPLICATE OF")]}


def plan(data, notes=None):
    """
    Return {'items': [...], 'groups': [{check, label, advice, count, gain}], 'score', 'score_after', 'gain',
    'temporary': [expired temporary rules], 'tighten': tighten()}. `notes` = rule notes (end date of temporary rules).
    """
    from pyfrc2g_web import review

    findings = data.get("audit") or []
    score = risk.score(findings)
    items = [f for f in findings if f.get("CHECK") in CATEGORIES]
    groups = []
    for check, (label, advice) in CATEGORIES.items():
        mine = [f for f in items if f["CHECK"] == check]
        if mine:
            gain = score - risk.score([f for f in findings if f.get("CHECK") != check])
            groups.append({"check": check, "label": label, "advice": advice, "count": len(mine), "gain": gain})
    after = risk.score([f for f in findings if f.get("CHECK") not in CATEGORIES])
    expired = [{"key": key, "end": end, "GATEWAY": rule.get("GATEWAY"), "RULE ORDER": rule.get("RULE ORDER"),
                "RULE": f"{rule.get('SOURCE', '')} -> {rule.get('DESTINATION', '')} {rule.get('PROTOCOL', '')} "
                        f"{rule.get('PORT', '')} {rule.get('COMMENT', '')}".strip()}
               for key, end, rule in review.expired_temporary(data, notes or {})]
    return {"items": items, "groups": groups, "score": score, "score_after": after, "gain": score - after,
            "temporary": expired, "tighten": tighten(data), "objects": objects(data)}


def to_csv(result):
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=FIELDS, extrasaction="ignore")
    writer.writeheader()
    for item in result["items"]:
        label, advice = CATEGORIES[item["CHECK"]]
        row = {"CATEGORY": label, "ADVICE": advice, **item}
        writer.writerow({k: csvsafe.cell(v) for k, v in row.items()})
    for item in result.get("temporary") or []:
        row = {"CATEGORY": "Temporary rule expired", "CHECK": "TEMPORARY_EXPIRED", "SEVERITY": "MEDIUM",
               "ADVICE": "The end date has passed: remove the rule.", "DETAIL": f"ended {item['end']}", **item}
        writer.writerow({k: csvsafe.cell(v) for k, v in row.items()})
    tidy = result.get("objects") or {}
    for kind, label, advice in (("unused", "Unused object", "No rule uses it: remove it if it is no longer needed."),
                                ("empty", "Empty object", "It holds nothing: remove it or fill it."),
                                ("duplicates", "Duplicate object", "Same content as another object: keep one.")):
        for item in tidy.get(kind) or []:
            row = {"CATEGORY": label, "CHECK": f"OBJECT_{kind.upper()}", "SEVERITY": "INFO", "ADVICE": advice,
                   "RULE": item["NAME"], "DETAIL": f"{item['TYPE']}: {item['CONTENT']}"
                   + (f" (same as {item['DUPLICATE OF']})" if item.get("DUPLICATE OF") else "")}
            writer.writerow({k: csvsafe.cell(v) for k, v in row.items()})
    for item in (result.get("tighten") or {}).get("items") or []:
        row = {"CATEGORY": "Broad rule to tighten", "CHECK": "TIGHTEN", "SEVERITY": "INFO",
               "DETAIL": f"{item['PACKETS']} packets, {item['BYTES']} bytes, {item['STATES']} states", **item}
        writer.writerow({k: csvsafe.cell(v) for k, v in row.items()})
    return out.getvalue()
