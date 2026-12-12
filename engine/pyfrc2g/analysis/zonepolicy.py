"""
Target zone policy: which services may go from one zone to another. The audit reports what the rules allow beyond it
(ZONE_POLICY), a drift from the target you defined (ZONE_TRUST, in zones.py, only looks at the trust levels).

File (--zone-policy policy-zones.yml, or the web page Trust zones):

    zone_policy:
      default: ignore            # ignore (default): a pair that is not listed is not checked; deny: it must be empty
      flows:
        - {from: GUEST, to: LAN, allow: none}
        - {from: LAN, to: DMZ, allow: [https, 8443/tcp, dns]}
        - {from: LAN, to: Internet, allow: any}
        - {from: "*", to: Firewall, allow: [ssh, icmp]}     # "*" = every zone

    # or one line per pair:
    zone_policy:
      "GUEST -> LAN": none
      "LAN -> DMZ": [https, dns]

Services: a name (http, https, ssh, rdp, dns, smtp, ntp, ...), "443/tcp", "8000-8100/tcp", "53" (tcp and udp),
"icmp", "any" (everything) or "none". A pass rule that reaches the pair with something else is a finding: HIGH when
it allows everything, MEDIUM for a service that is not on the list. Zones are named as in the matrix.
"""

import json

CHECK = "ZONE_POLICY"
SERVICES = {
    "http": [("tcp", 80, 80)], "https": [("tcp", 443, 443)], "web": [("tcp", 80, 80), ("tcp", 443, 443)],
    "ssh": [("tcp", 22, 22)], "rdp": [("tcp", 3389, 3389)], "telnet": [("tcp", 23, 23)],
    "dns": [("tcp", 53, 53), ("udp", 53, 53)], "ntp": [("udp", 123, 123)], "smtp": [("tcp", 25, 25)],
    "smtps": [("tcp", 465, 465), ("tcp", 587, 587)], "imaps": [("tcp", 993, 993)], "ldap": [("tcp", 389, 389)],
    "ldaps": [("tcp", 636, 636)], "snmp": [("udp", 161, 161)], "syslog": [("udp", 514, 514)],
    "smb": [("tcp", 445, 445)], "dhcp": [("udp", 67, 68)], "ftp": [("tcp", 21, 21)],
    "mysql": [("tcp", 3306, 3306)], "postgres": [("tcp", 5432, 5432)], "mssql": [("tcp", 1433, 1433)],
    "icmp": [("icmp", 0, 65535)],
}
MAX_FLOWS = 500


class ZonePolicyError(ValueError):
    pass


def _service(token):
    """[(protocol, low, high)] of one service token; ("any",) for any."""
    text = str(token).strip().lower()
    if text in ("any", "all", "*"):
        return "any"
    if text in ("none", ""):
        return []
    if text in SERVICES:
        return list(SERVICES[text])
    port, _, proto = text.partition("/")
    protos = [proto] if proto else ["tcp", "udp"]
    if any(p not in ("tcp", "udp") for p in protos):
        raise ZonePolicyError(f"service '{token}': protocol tcp or udp (or a name: {', '.join(sorted(SERVICES))}).")
    try:
        low, _, high = port.partition("-")
        low, high = int(low), int(high or low)
    except ValueError as e:
        raise ZonePolicyError(f"service '{token}': a name, a port, a range or 'port/proto'.") from e
    if not 0 <= low <= high <= 65535:
        raise ZonePolicyError(f"service '{token}': ports from 0 to 65535.")
    return [(p, low, high) for p in protos]


def _allow(value):
    """Normalise "allow" (a token or a list) into 'any' or a list of (protocol, low, high)."""
    tokens = value if isinstance(value, (list, tuple)) else [value]
    out = []
    for token in tokens:
        service = _service(token)
        if service == "any":
            return "any"
        out.extend(service)
    return out


def parse_zone_policy(text):
    """Parse the YAML / JSON text into {"default": "ignore"|"deny", "flows": [{"from", "to", "allow", "raw"}]}."""
    try:
        import yaml

        data = yaml.safe_load(text) or {}
    except ImportError:
        data = json.loads(text or "{}")
    except Exception as e:
        raise ZonePolicyError(f"invalid file: {e}") from e
    if not isinstance(data, dict):
        raise ZonePolicyError("expected a mapping under 'zone_policy:'.")
    block = data.get("zone_policy", data.get("policy", data))
    if not isinstance(block, dict):
        raise ZonePolicyError("zone_policy: expected 'flows:' or one 'A -> B: services' line per pair.")
    default = str(block.get("default", "ignore")).lower()
    if default not in ("ignore", "deny"):
        raise ZonePolicyError("default: ignore or deny.")
    entries = []
    for flow in block.get("flows") or []:
        if not isinstance(flow, dict) or "from" not in flow or "to" not in flow:
            raise ZonePolicyError("each flow: {from: ZONE, to: ZONE, allow: [services]}.")
        entries.append((str(flow["from"]).strip(), str(flow["to"]).strip(), flow.get("allow", "none")))
    for key, value in block.items():
        if "->" in str(key):
            src, _, dst = str(key).partition("->")
            entries.append((src.strip(), dst.strip(), value))
    if len(entries) > MAX_FLOWS:
        raise ZonePolicyError(f"at most {MAX_FLOWS} flows.")
    flows = [{"from": s, "to": d, "allow": _allow(a), "raw": a} for s, d, a in entries]
    if not flows and default == "ignore":
        raise ZonePolicyError("no flow in the zone policy.")
    return {"default": default, "flows": flows}


def load_zone_policy(path):
    with open(path, encoding="utf-8") as f:
        return parse_zone_policy(f.read())


def _allowed_for(policy, src, dst):
    """Allowed services of a pair: 'any', a list, or None when the pair is not checked."""
    specific = wildcard = None
    for flow in policy["flows"]:
        fs, fd = flow["from"].lower(), flow["to"].lower()
        if fs in (src.lower(), "*") and fd in (dst.lower(), "*"):
            if "*" in (fs, fd):
                wildcard = flow["allow"] if wildcard is None else wildcard
            else:
                specific = flow["allow"] if specific is None else specific
    if specific is not None:
        return specific
    if wildcard is not None:
        return wildcard
    return [] if policy["default"] == "deny" else None


def _outside(rule, allowed):
    """None when the rule stays inside the allowed services, else a text of what exceeds."""
    if allowed == "any":
        return None
    protos = rule.protos if rule.protos is not None else frozenset({"tcp", "udp", "icmp"})
    if rule.protos is None and rule.ports.any:
        return "all traffic"
    extra = []
    for proto in sorted(protos):
        if proto not in ("tcp", "udp"):
            if not any(p == proto or (p == "icmp" and proto.startswith(("icmp", "ipv6-icmp"))) for p, _, _ in allowed):
                extra.append(proto)
            continue
        mine = [(lo, hi) for p, lo, hi in allowed if p == proto]
        if rule.ports.any or not rule.ports.known:
            extra.append(f"{proto}/any" if rule.ports.any else f"{proto}/{rule.ports.raw}")
            continue
        for lo, hi in rule.ports.ranges:
            if not any(alo <= lo and hi <= ahi for alo, ahi in mine):
                extra.append(f"{proto}/{lo}" if lo == hi else f"{proto}/{lo}-{hi}")
    return ", ".join(dict.fromkeys(extra)) or None


def policy_findings(rows, gateway_type, policy, gateway):
    """ZONE_POLICY findings (AUDIT_FIELDNAMES dicts): pass rules that exceed the target policy of a zone pair."""
    from pyfrc2g.analysis.audit import make_finding
    from pyfrc2g.analysis.matrix import pass_flows

    if not policy:
        return []
    findings, seen = [], set()
    for src, dst, rule, certain in pass_flows(rows, gateway_type):
        allowed = _allowed_for(policy, src, dst)
        if allowed is None:
            continue
        what = _outside(rule, allowed)
        if what is None:
            continue
        key = (src, dst, rule.row.get("RULE ID"), rule.row.get("RULE ORDER"), rule.group)
        if key in seen:
            continue
        seen.add(key)
        everything = what == "all traffic"
        severity = "HIGH" if everything or allowed == [] else "MEDIUM"
        want = "nothing" if allowed == [] else ", ".join(
            dict.fromkeys(f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}" for p, lo, hi in allowed))
        note = "" if certain else " (an address could not be resolved: to be checked)"
        findings.append(make_finding(
            severity, CHECK, rule.row,
            f"{src} -> {dst}: the target policy allows {want}, this rule allows {what}{note}."))
    return findings


def describe(policy):
    """Short text of a policy, for the reports."""
    n = len(policy["flows"])
    return f"{n} flow(s), default {policy['default']}"


__all__ = ["CHECK", "ZonePolicyError", "describe", "load_zone_policy", "parse_zone_policy", "policy_findings"]
