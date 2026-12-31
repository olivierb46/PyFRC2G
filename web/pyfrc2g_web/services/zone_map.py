"""
Zone map: the zone matrices of all the firewalls put together. For each pair of zones (from, to), how many firewalls
let the traffic through ("allowed"), let some through ("partial") or block it. Only the firewall types whose analysis
has a zone matrix (pfSense, OPNsense, FortiGate, nfSensei) take part.
"""

MAX_ZONES = 14
ORDER = ("ALLOWED", "PARTIAL", "BLOCKED")


def build(items):
    """items: [{"gateway", "data"}] (see exports.collect). Return {"zones", "cells": {(from, to): {...}}, "firewalls"},
    or None when no analysis has a matrix."""
    cells, weight, used = {}, {}, 0
    for item in items:
        matrix = (item["data"] or {}).get("matrix") or {}
        if not matrix.get("cells"):
            continue
        used += 1
        for key, value in matrix["cells"].items():
            source, _, destination = key.partition("|")
            status = value[0] if value else ""
            if status not in ORDER or source == destination:
                continue
            cell = cells.setdefault((source, destination), {s: 0 for s in ORDER} | {"firewalls": []})
            cell[status] += 1
            cell["firewalls"].append(f"{item['gateway']['name']}: {status.lower()}")
            weight[source] = weight.get(source, 0) + (status != "BLOCKED")
            weight[destination] = weight.get(destination, 0) + (status != "BLOCKED")
    if not used:
        return None
    zones = sorted(weight, key=lambda z: (-weight[z], z.lower()))[:MAX_ZONES]
    zones.sort(key=str.lower)
    for cell in cells.values():
        cell["worst"] = next(s for s in ORDER if cell[s])
        cell["title"] = "; ".join(cell["firewalls"][:8])
    return {"zones": zones, "cells": cells, "firewalls": used}
