"""
What-if for a firewall rule: add a rule to the stored rules of a firewall and see what the audit says about the
result (new findings, findings that go away, rules that become shadowed or redundant, and the risk score).

The audit is the one of the engine, run on the stored rules (with the alias tables saved with the analysis). It
covers the checks on the rules themselves; the compliance policy and the traffic counters (unused rules) are not
part of it. The rule is only simulated: nothing is sent to the firewall.
"""

from collections import Counter
from types import SimpleNamespace

from pyfrc2g.analysis import risk
from pyfrc2g.analysis.audit import audit_rules
from pyfrc2g.analysis.exceptions import rule_key
from pyfrc2g.analysis.matrix import build_matrix
from pyfrc2g.analysis.zonepolicy import ZonePolicyError, parse_zone_policy, policy_findings
from pyfrc2g.analysis.zones import trust_findings
from pyfrc2g.model.rules import interface_names, interface_of

from pyfrc2g_web.services import flow_search

PROPOSED = "(proposed rule)"
IGNORED = ("UNUSED", "NO_RECENT_TRAFFIC")  # Traffic counters say nothing about a rule that does not exist yet.
FIELDS = 200
MAX_RULES = 5000
MAX_CHANGES = 50
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class SimulationError(ValueError):
    pass


def interfaces(data):
    """Return [(display name, GATEWAY value)] of the interfaces holding rules, floating rules included."""
    seen = {}
    for row in data.get("rules") or []:
        seen.setdefault(interface_of(row), row.get("GATEWAY", ""))
    return list(seen.items())


def _config(data, settings):
    return SimpleNamespace(gateway_type=data.get("gateway_type") or "pfsense",
                           admin_ports=list(settings.get("admin_ports") or []),
                           sensitive_ports=list(settings.get("sensitive_ports") or []),
                           wan_interfaces=list(settings.get("wan_interfaces") or ["wan"]))


def _ifaces_of(group, interface_map):
    """Interface ids of a GATEWAY value ('fw/DMZ' -> {'opt1'}): the stored rows keep the names shown, not the ids."""
    by_label = {str(label).lower(): str(iface).lower() for iface, label in (interface_map or {}).items()}
    return {by_label.get(name, name) for name in interface_names(group)}


def _rows(data, with_interfaces=False):
    """
    Copies of the stored rules (the audit works on dicts it may complete). The zone matrix needs the interface of
    each rule, which the stored rules do not keep (only their display name): `with_interfaces` restores it
    (floating rules, whose interfaces are not stored, apply to every interface).
    """
    rows = [dict(r) for r in data.get("rules") or []]
    if with_interfaces:
        interface_map = (data.get("maps") or {}).get("interface_map")
        for row in rows:
            if str(row.get("FLOATING") or "") not in ("True", "1"):
                row["_IFACES"] = _ifaces_of(row.get("GATEWAY"), interface_map)
    return rows


def _proposed_row(group, rule, number=1):
    """Row of a proposed rule; each one has its own RULE ID so that its findings stay apart from the others'."""
    return {"GATEWAY": group, "RULE ORDER": "0", "ACTION": rule["action"], "SOURCE": rule["source"],
            "DESTINATION": rule["destination"], "PROTOCOL": rule["protocol"], "PORT": rule["port"],
            "COMMENT": rule["comment"], "DISABLED": "False", "FLOATING": "False",
            "RULE ID": PROPOSED if number == 1 else f"{PROPOSED[:-1]} {number})",
            "IP VERSION": flow_search._version_label(rule["source"] + " " + rule["destination"]) or "IPv4",
            "AUTOMATIC": "False", "DIRECTION": "in"}


def _insert(rows, row, position):
    """Insert the proposed rule in its interface at `position` (1-based, None = last) and renumber that interface."""
    group = [i for i, r in enumerate(rows) if r.get("GATEWAY") == row["GATEWAY"]]
    orders = [int(rows[i].get("RULE ORDER") or 0) for i in group]
    at = max(orders, default=0) + 1 if position is None else max(1, min(position, max(orders, default=0) + 1))
    index = next((i for i in group if int(rows[i].get("RULE ORDER") or 0) >= at),
                 (group[-1] + 1) if group else len(rows))
    for i in group:
        if int(rows[i].get("RULE ORDER") or 0) >= at:
            rows[i]["RULE ORDER"] = str(int(rows[i]["RULE ORDER"] or 0) + 1)
    row["RULE ORDER"] = str(at)
    rows.insert(index, row)
    return at


def _audit(rows, config, zones=None, data=None, zone_policy=None):
    """The audit findings of the rules, with the trust zones and the target zone policy when there are any."""
    findings = audit_rules(rows, config)
    if zone_policy:
        findings += policy_findings(rows, config.gateway_type, zone_policy, (data or {}).get("gateway") or "")
    if zones:
        matrix = build_matrix(rows, config.gateway_type)
        findings += trust_findings(matrix, zones, (data or {}).get("gateway") or "",
                                   ((data or {}).get("maps") or {}).get("interface_map"))
    return [f for f in findings if f.get("CHECK") not in IGNORED and not f["CHECK"].startswith("POLICY")]


def _key(finding):
    return finding["CHECK"], rule_key(finding)


def _pick(findings, counts):
    """`counts` (a Counter of keys): that many findings of each key (the same key can be raised several times)."""
    picked, left = [], dict(counts)
    for f in findings:
        key = _key(f)
        if left.get(key, 0) > 0:
            left[key] -= 1
            picked.append(f)
    return picked


def _clean_rule(rule):
    """Validated copy of a proposed rule (see run)."""
    names = ("action", "source", "destination", "protocol", "port", "comment")
    rule = {k: str(rule.get(k, "") or "").strip() for k in names}
    if rule["action"].lower() not in ("pass", "block", "reject"):
        raise SimulationError("Action: pass, block or reject.")
    rule["action"] = rule["action"].lower()
    if not rule["source"] or not rule["destination"] or max(len(v) for v in rule.values()) > FIELDS:
        raise SimulationError("Give a source and a destination (address, network or alias), 200 characters at most.")
    rule["protocol"] = rule["protocol"].lower() or "any"
    if rule["protocol"] not in flow_search.PROTOCOLS:
        raise SimulationError("Protocol: any, tcp, udp or icmp.")
    rule["port"] = rule["port"] or "any"
    return rule


def _delete(rows, group, order):
    """Remove the rule number `order` of a group and renumber the ones after it. Return its summary."""
    index = next((i for i, r in enumerate(rows) if r.get("GATEWAY") == group
                  and str(r.get("RULE ORDER") or "") == str(order)), None)
    if index is None:
        raise SimulationError(f"No rule #{order} on {group.rsplit('/', 1)[-1]}.")
    removed = rows.pop(index)
    for r in rows:
        if r.get("GATEWAY") == group and int(r.get("RULE ORDER") or 0) > int(order):
            r["RULE ORDER"] = str(int(r["RULE ORDER"]) - 1)
    return removed


def _apply(rows, op, groups, interface_map, zones):
    """Apply one change to the rows; return a text that says what was done."""
    group = groups.get(op["interface"])
    if group is None:
        raise SimulationError(f"Unknown interface '{op['interface']}': choose one of the interfaces of the firewall.")
    kind = op.get("op", "add")
    if kind == "add":
        number = 1 + sum(1 for r in rows if str(r.get("RULE ID") or "").startswith(PROPOSED[:-1]))
        proposed = _proposed_row(group, _clean_rule(op), number)
        if zones:
            proposed["_IFACES"] = _ifaces_of(group, interface_map)
        at = _insert(rows, proposed, op.get("position"))
        return (f"add {proposed['ACTION']} {proposed['SOURCE']} -> {proposed['DESTINATION']} "
                f"at #{at} of {op['interface']}")
    if not (str(op.get("order") or "").isascii() and str(op.get("order") or "").isdigit()):
        raise SimulationError(f"{kind}: give the number of the rule.")
    if kind == "delete":
        removed = _delete(rows, group, op["order"])
        return f"delete #{op['order']} of {op['interface']} ({removed.get('SOURCE')} -> {removed.get('DESTINATION')})"
    if kind == "disable":
        row = next((r for r in rows if r.get("GATEWAY") == group
                    and str(r.get("RULE ORDER") or "") == str(op["order"])), None)
        if row is None:
            raise SimulationError(f"No rule #{op['order']} on {op['interface']}.")
        row["DISABLED"] = "True"
        return f"disable #{op['order']} of {op['interface']} ({row.get('SOURCE')} -> {row.get('DESTINATION')})"
    raise SimulationError(f"Unknown change '{kind}': add, delete or disable.")


def simulate_changes(data, settings, ops, zones=None):
    """
    Apply a list of changes (add / delete / disable a rule) to the stored rules, one after the other, and compare the
    audit before and after. Each change is a dict: {"op", "interface", ...} (add: action, source, destination,
    protocol, port, comment, position; delete / disable: order = the number of the rule at that moment).

    Return {"new", "gone", "steps", "score_before", "score_after", "warning"} (see run).
    """
    if not ops:
        raise SimulationError("No change to simulate.")
    if len(ops) > MAX_CHANGES:
        raise SimulationError(f"At most {MAX_CHANGES} changes.")
    if len(data.get("rules") or []) > MAX_RULES:
        raise SimulationError(f"Too many rules to simulate ({MAX_RULES} at most).")
    groups = dict(interfaces(data))
    interface_map = (data.get("maps") or {}).get("interface_map")
    config = _config(data, settings)
    zone_policy = None
    if (settings.get("zone_policy") or "").strip():
        try:
            zone_policy = parse_zone_policy(settings["zone_policy"])
        except ZonePolicyError:
            zone_policy = None  # An invalid policy is reported when it is saved; the simulation goes on without it.
    needs_zones = bool(zones) or bool(zone_policy)
    with flow_search.maps_installed(data):
        before = _audit(_rows(data, needs_zones), config, zones, data, zone_policy)
        rows = _rows(data, needs_zones)
        steps = []
        for number, op in enumerate(ops, 1):
            try:
                steps.append(_apply(rows, op, groups, interface_map, needs_zones))
            except SimulationError as e:
                raise SimulationError(f"Change {number}: {e}") from e
        after = _audit(rows, config, zones, data, zone_policy)
    was, now = Counter(map(_key, before)), Counter(map(_key, after))
    new = sorted(_pick(after, now - was), key=lambda f: SEVERITY_ORDER.get(f["SEVERITY"], 9))
    gone = sorted(_pick(before, was - now), key=lambda f: SEVERITY_ORDER.get(f["SEVERITY"], 9))
    return {"new": new, "gone": gone, "steps": steps, "score_before": risk.score(before),
            "score_after": risk.score(after), "warning": "" if data.get("maps") else flow_search.NO_MAPS}


def parse_changes(text):
    """
    Parse a change file into a list of changes. CSV (header: op, interface, action, source, destination, protocol,
    port, comment, position, order; op is add by default), or a JSON / YAML list of the same keys.
    """
    import csv
    import io
    import json

    text = (text or "").strip()
    if not text:
        raise SimulationError("The change file is empty.")
    if len(text) > 200_000:
        raise SimulationError("The change file is too large.")
    if text[0] in "[{":
        try:
            data = json.loads(text)
        except ValueError as e:
            raise SimulationError(f"Invalid JSON: {e}") from e
        items = data.get("changes") if isinstance(data, dict) else data
    elif "," in text.splitlines()[0] and "interface" in text.splitlines()[0].lower():
        items = list(csv.DictReader(io.StringIO(text)))
    else:
        try:
            import yaml

            data = yaml.safe_load(text)
        except Exception as e:
            raise SimulationError("Unreadable change file: use CSV (with a header line), JSON or YAML.") from e
        items = data.get("changes") if isinstance(data, dict) else data
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        raise SimulationError("Expected a list of changes.")
    ops = []
    for item in items:
        item = {str(k).strip().lower(): ("" if v is None else str(v).strip()) for k, v in item.items() if k}
        op = {k: item.get(k, "") for k in ("op", "interface", "action", "source", "destination", "protocol", "port",
                                           "comment", "order")}
        op["op"] = (op["op"] or "add").lower()
        position = item.get("position", "")
        op["position"] = int(position) if position.isascii() and position.isdigit() else None
        if not op["interface"]:
            raise SimulationError("Each change needs an interface.")
        ops.append(op)
    return ops


def run(data, settings, interface, rule, position=None, zones=None):
    """Simulate adding `rule` to `interface`, at `position` (1-based, None = last).

    Return {"new", "gone", "order", "score_before", "score_after", "warning"}: the findings that appear and those
    that disappear (audit findings), the order the rule gets, and the risk score before and after.
    `zones` = {zone: trust level} of the firewall: traffic towards a more trusted zone is then part of the audit.
    Raises SimulationError (or flow_search.FlowError when an analysis holds the engine for too long).
    """
    rule = _clean_rule(rule)
    if interface not in dict(interfaces(data)):
        raise SimulationError("Choose one of the interfaces of the firewall.")
    result = simulate_changes(data, settings, [{**rule, "op": "add", "interface": interface, "position": position}],
                              zones)
    group = dict(interfaces(data))[interface]
    # The number the rule got: position, or the next number of the group.
    orders = [int(r.get("RULE ORDER") or 0) for r in data.get("rules") or [] if r.get("GATEWAY") == group]
    last = max(orders, default=0) + 1
    result["order"] = last if position is None else max(1, min(position, last))
    return result
