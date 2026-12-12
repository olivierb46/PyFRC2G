"""
Consistency between the NAT and the filter rules (pfSense and OPNsense: pf filters the translated packet).

NAT_NO_RULE     a port forward (destination NAT) that no pass rule lets through: the filter sees the translated
                packet (to TARGET : TARGET PORT, on the interface of the forward), so a pass rule must match that.
                MEDIUM when no rule matches (the default deny drops it): the
                service is down, not exposed. A forward whose "Filter rule association" is "pass" is left out.
NAT_BLOCKED     the same, but a block / reject rule matches first.
FILTER_NO_NAT   a pass rule on an Internet-facing interface towards a private address with no port forward behind
                it: the rule cannot work, unless the address is routed publicly (then it is a direct exposure).
"""

from pyfrc2g.model import netmodel

NO_RULE, BLOCKED, NO_NAT = "NAT_NO_RULE", "NAT_BLOCKED", "FILTER_NO_NAT"
_ANY = ("", "any", "*")
# pf: the filter sees the translated packet. (FortiGate policies match the virtual IP, not this: not checked.)
PF_STATE = ("pfsense", "opnsense")


def _is_any(text):
    return str(text or "").strip().lower() in _ANY


def _probe(target, port, protocol):
    """A compiled rule that stands for the packet that gets through the filter after the translation."""
    return netmodel.compiled({
        "SOURCE": "any", "DESTINATION": target, "PORT": port, "PROTOCOL": protocol or "any",
        "ACTION": "pass", "IP VERSION": "IPv4", "DISABLED": "False", "FLOATING": "False", "AUTOMATIC": "False",
        "RULE ORDER": "0", "GATEWAY": "", "DIRECTION": "in"})


def _decision(rules, probe):
    """('pass'|'block'|None, rule): what the first rule that surely matches the whole packet does."""
    for rule in rules:
        if rule.action not in ("pass", "block", "reject") or not rule.quick:
            continue
        if netmodel.rule_covers(rule, probe):
            return ("pass" if rule.action == "pass" else "block"), rule
        if rule.action == "pass" and netmodel.rule_intersects(rule, probe) in (True, None):
            return "pass", rule  # Part of the traffic is let through: the forward is not dead.
    return None, None


def _forwards(nat_rows):
    return [n for n in nat_rows or [] if n.get("TYPE") == "PORT FORWARD" and n.get("DISABLED") != "True"]


def nat_findings(nat_rows, rows, gateway, gateway_type):
    """NAT_NO_RULE / NAT_BLOCKED / FILTER_NO_NAT findings (AUDIT_FIELDNAMES dicts)."""
    from pyfrc2g.analysis.audit import make_finding
    from pyfrc2g.analysis.matrix import rules_for_interface

    forwards = _forwards(nat_rows)
    if gateway_type not in PF_STATE or not rows:
        return []
    compiled = [r for r in netmodel.compile_rules(rows) if r.enabled]
    findings = []
    targets = []
    for nat in forwards:
        target = nat.get("TARGET")
        if _is_any(target) or target in ("Interface address", "No NAT"):
            continue
        port = nat.get("DESTINATION PORT") if _is_any(nat.get("TARGET PORT")) else nat.get("TARGET PORT")
        probe = _probe(target, port, nat.get("PROTOCOL"))
        targets.append(probe)
        if str(nat.get("_ASSOC") or "").strip().lower() == "pass":
            continue  # "Filter rule association: pass": the forward lets the traffic through itself.
        iface = netmodel.interface_id(nat.get("INTERFACE"))
        if iface is None or not probe.dst.known:
            continue
        decision, rule = _decision(rules_for_interface(compiled, gateway_type, iface), probe)
        label = (f"port forward {nat.get('INTERFACE')} {nat.get('DESTINATION')}:{nat.get('DESTINATION PORT')} -> "
                 f"{target}:{nat.get('TARGET PORT')} ({nat.get('PROTOCOL')})")
        if decision == "pass":
            continue
        why = ("no pass rule on this interface lets the translated traffic through (default deny): the forward "
               "does not work" if decision is None else
               f"rule #{rule.order or 'auto'} blocks the translated traffic first: the forward does not work")
        findings.append({
            "SEVERITY": "MEDIUM", "CHECK": NO_RULE if decision is None else BLOCKED,
            "GATEWAY": f"{gateway}/{nat.get('INTERFACE')}", "RULE ORDER": "", "RULE ID": nat.get("RULE ID", ""),
            "RULE": label, "DETAIL": f"{label}: {why}. Fix: add a pass rule to {target} port {port} on "
                      f"{nat.get('INTERFACE')}, or remove the forward."})
    wan = netmodel.wan_interfaces() | ({"wan"} if "wan" in netmodel.interface_ids() else set())
    local = netmodel.local_networks()
    for rule in compiled:
        if (rule.action != "pass" or rule.automatic or rule.floating or not (rule.ifaces & wan)
                or rule.dst.any or rule.dst.negated or not rule.dst.known or not rule.dst.nets):
            continue
        if not all(n.is_private and netmodel._nets_cover(local, [n]) for n in rule.dst.nets):
            continue  # Not an internal address: a rule to the firewall itself or to a public address.
        if any(netmodel.rule_intersects(rule, probe) is not False for probe in targets):
            continue
        findings.append(make_finding(
            "LOW", NO_NAT, rule.row,
            f"Pass rule from the Internet side to the private address {rule.row.get('DESTINATION')} "
            f"[{rule.row.get('PORT')}] with no port forward to it: a private address is not reachable from the "
            f"Internet unless it is routed (then this is a direct exposure). Fix: add the port forward, or remove "
            f"the rule."))
    return findings
