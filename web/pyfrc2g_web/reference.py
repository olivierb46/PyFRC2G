"""
Comparison with a reference: a firewall taken as the model (a "golden" configuration, the best site...) or the
average of the fleet. For every other firewall: the risk score and the findings against the reference, and the
kinds of findings it has more of (or fewer). Only reads the stored analyses.
"""

from collections import Counter

TOP = 5


def _profile(item):
    data = item["data"] or {}
    gw = item["gateway"]
    checks = Counter(f.get("CHECK") for f in data.get("audit") or [] if f.get("CHECK"))
    severities = data.get("severities") or {}
    return {"name": gw["name"], "site": gw.get("site") or "", "score": gw.get("score"),
            "findings": sum(checks.values()), "critical": severities.get("CRITICAL", 0),
            "high": severities.get("HIGH", 0), "rules": gw.get("rules") or 0, "checks": checks}


def build(items, reference=None):
    """
    items: [{"gateway", "data"}] (see exports.collect); reference: the name of a firewall, or None = fleet average.
    Return {"reference": {"name", "score", "findings", "critical", "high", "rules", "average": bool},
            "rows": [...], "missing": True when the named reference is not among the analysed firewalls}.
    """
    profiles = [_profile(i) for i in items if i["data"]]
    base = next((p for p in profiles if p["name"] == reference), None) if reference else None
    if reference and base is None:
        return {"reference": None, "rows": [], "missing": True}
    others = [p for p in profiles if p is not base]
    if base is None:  # The average of the fleet.
        scored = [p["score"] for p in profiles if p["score"] is not None]
        total = Counter()
        for p in profiles:
            total.update(p["checks"])
        n = len(profiles) or 1
        base = {"name": "Fleet average", "site": "", "average": True,
                "score": round(sum(scored) / len(scored)) if scored else None,
                "findings": round(sum(p["findings"] for p in profiles) / n, 1),
                "critical": round(sum(p["critical"] for p in profiles) / n, 1),
                "high": round(sum(p["high"] for p in profiles) / n, 1),
                "rules": round(sum(p["rules"] for p in profiles) / n),
                "checks": Counter({k: v / n for k, v in total.items()})}
        others = profiles
    rows = []
    for p in others:
        more = sorted(((c, p["checks"][c] - base["checks"].get(c, 0)) for c in p["checks"]
                       if p["checks"][c] - base["checks"].get(c, 0) >= 1), key=lambda x: -x[1])
        fewer = sorted(((c, base["checks"][c] - p["checks"].get(c, 0)) for c in base["checks"]
                        if base["checks"][c] - p["checks"].get(c, 0) >= 1), key=lambda x: -x[1])
        delta = (p["score"] - base["score"]) if p["score"] is not None and base["score"] is not None else None
        rows.append({**{k: p[k] for k in ("name", "site", "score", "findings", "critical", "high", "rules")},
                     "delta": delta, "delta_findings": round(p["findings"] - base["findings"], 1),
                     "more": [(c, round(n, 1)) for c, n in more[:TOP]],
                     "fewer": [(c, round(n, 1)) for c, n in fewer[:TOP]]})
    rows.sort(key=lambda r: (r["delta"] is None, -(r["delta"] or 0), r["name"]))
    shown = {k: base[k] for k in ("name", "score", "findings", "critical", "high", "rules")}
    shown["average"] = bool(base.get("average"))
    return {"reference": shown, "rows": rows, "missing": False}
