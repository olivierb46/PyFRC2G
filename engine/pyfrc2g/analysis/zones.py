"""
Trust zones: a trust level per zone (interface), and the findings about traffic that goes from a zone to a more
trusted one.

Levels, from the least to the most trusted: low (DMZ, guests, Wi-Fi, IoT), medium, high (the internal LAN) and
critical (servers, databases, administration). A zone without a level is left out: nothing is assumed. The Internet
side (WAN) is not a zone here: the exposure of the WAN is the job of the WAN_EXPOSED check.

The finding ZONE_TRUST comes from the zone matrix (which already accounts for the rules that block traffic before
a pass rule): for each pair "source zone -> destination zone" where traffic is allowed and the destination is more
trusted than the source, the severity depends on how open the traffic is and on how sensitive the destination is:

                       destination medium   destination high   destination critical
    all traffic open        MEDIUM               HIGH               CRITICAL
    some services/hosts     LOW                  MEDIUM             HIGH

Traffic that comes from a LOW-trust zone (a DMZ, guests: the most exposed zones) counts one level higher, without
going beyond HIGH except all traffic open towards a critical zone (CRITICAL):

                       destination medium   destination high   destination critical
    all traffic open        HIGH                 HIGH               CRITICAL
    some services/hosts     MEDIUM               HIGH               HIGH

Zones are named as in the reports ("DMZ", "LAN"; the interface id such as opt1 is accepted too). When the firewalls do
not name their interfaces the same way, a name can be a pattern with "*" (any text) and "?" (one character), case
ignored: "*DMZ*" covers "DMZ", "OPT_DMZ" and "DMZ Lyon". A name written in full wins over a pattern, and the longer
pattern (the more specific) wins over the shorter. In a file
(--zones zones.yml, or a "zones" entry of a firewall in config.py):

    zones:
      DMZ: low
      GUEST: low
      LAN: high
      SERVERS: critical
"""

import fnmatch
import json
import re

CHECK = "ZONE_TRUST"
LEVELS = ("low", "medium", "high", "critical")
RANK = {level: rank for rank, level in enumerate(LEVELS, 1)}
SEVERITY = {("ALLOWED", "medium"): "MEDIUM", ("ALLOWED", "high"): "HIGH", ("ALLOWED", "critical"): "CRITICAL",
            ("PARTIAL", "medium"): "LOW", ("PARTIAL", "high"): "MEDIUM", ("PARTIAL", "critical"): "HIGH"}
BUMPED = {"LOW": "MEDIUM", "MEDIUM": "HIGH"}  # One level higher for a low-trust source (HIGH and CRITICAL stay).
_NAME = re.compile(r"^[\w*?][\w .:/+*?-]{0,63}$", re.UNICODE)
MAX_ZONES = 100
_SPECIAL = ("firewall", "internet")


class ZoneError(ValueError):
    pass


def _check(name, level):
    name, level = str(name).strip(), str(level).strip().lower()
    if not _NAME.match(name):
        raise ZoneError(f"zone name '{name}': letters, digits, spaces, '.', '_', ':', '/', '+' or '-'.")
    if name.lower() in _SPECIAL:
        raise ZoneError(f"'{name}' is not a zone of the firewall (traffic to the firewall itself and to the "
                        "Internet is covered by other checks).")
    if level not in RANK:
        raise ZoneError(f"zone {name}: level must be {', '.join(LEVELS)} (not '{level}').")
    return name, level


def parse_zones(text):
    """Parse a YAML or JSON text ({"zones": {name: level}} or just {name: level}) into {name: level}."""
    try:
        import yaml

        data = yaml.safe_load(text) or {}
    except ImportError:
        data = json.loads(text or "{}")
    except Exception as e:
        raise ZoneError(f"invalid file: {e}") from e
    mapping = data.get("zones", data) if isinstance(data, dict) else None
    if not isinstance(mapping, dict):
        raise ZoneError("expected a mapping 'zone: level' (under 'zones:').")
    if len(mapping) > MAX_ZONES:
        raise ZoneError(f"at most {MAX_ZONES} zones.")
    return dict(_check(name, level) for name, level in mapping.items())


def parse_lines(text):
    """Parse the lines 'NAME = level' (comments start with #) into {name: level}."""
    zones = {}
    for number, line in enumerate((text or "").splitlines(), 1):
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        name, sep, level = (part.strip() for part in line.partition("="))
        if not sep:
            raise ZoneError(f"line {number}: write 'ZONE = level' (levels: {', '.join(LEVELS)}).")
        try:
            name, level = _check(name, level)
        except ZoneError as e:
            raise ZoneError(f"line {number}: {e}") from e
        zones[name] = level
    if len(zones) > MAX_ZONES:
        raise ZoneError(f"at most {MAX_ZONES} zones.")
    return zones


def to_lines(zones):
    return "\n".join(f"{name} = {level}" for name, level in zones.items())


def load_zones(path):
    with open(path, encoding="utf-8") as f:
        return parse_zones(f.read())


def _cells(matrix):
    """(source, destination, status, detail) of a matrix: the one of the engine or the one stored by the web."""
    cells = matrix.get("cells") or {}
    for key, value in cells.items():
        src, dst = key if isinstance(key, tuple) else key.split("|", 1)
        yield src, dst, value[0], value[1]


def is_pattern(name):
    return "*" in name or "?" in name


def resolve_levels(zones, interface_map=None, names=None):
    """
    {zone display name (lower case): level} from {zone name, pattern or interface id: level} and {id: display name}.
    `names` = the zone names of the firewall: a pattern ("*dmz*") gives its level to each name it matches, unless
    that name has a level of its own (the longest pattern wins when several match).
    """
    levels = {str(name).lower(): level for name, level in (zones or {}).items() if not is_pattern(str(name))}
    for iface, label in (interface_map or {}).items():
        if str(iface).lower() in levels:
            levels.setdefault(str(label).lower(), levels[str(iface).lower()])
    patterns = sorted(((str(n).lower(), lv) for n, lv in (zones or {}).items() if is_pattern(str(n))),
                      key=lambda item: -len(item[0].replace("*", "").replace("?", "")))
    for name in {str(n).lower() for n in names or ()}:
        if name in levels:
            continue
        for pattern, level in patterns:
            if fnmatch.fnmatchcase(name, pattern):
                levels[name] = level
                break
    return levels


def trust_findings(matrix, zones, gateway, interface_map=None):
    """
    ZONE_TRUST findings (AUDIT_FIELDNAMES dicts) of a zone matrix. `zones` = {zone name or interface id: level};
    `interface_map` = {interface id: display name}, to accept the ids.
    """
    if not matrix or not zones:
        return []
    cells = list(_cells(matrix))
    levels = resolve_levels(zones, interface_map, {n for src, dst, _, _ in cells for n in (src, dst)})
    wan = {src for src, dst, status, detail in cells if dst == "Internet" and status == "-" and not detail}
    findings = []
    for src, dst, status, detail in cells:
        low, high = levels.get(src.lower()), levels.get(dst.lower())
        if src in wan or not low or not high or RANK[low] >= RANK[high] or status not in ("ALLOWED", "PARTIAL"):
            continue
        severity = SEVERITY.get((status, high))
        if severity is None:
            continue
        if low == "low":
            severity = BUMPED.get(severity, severity)
        what = ("all traffic is allowed" if status == "ALLOWED"
                else "some services or hosts are allowed")
        findings.append({
            "SEVERITY": severity, "CHECK": CHECK, "GATEWAY": f"{gateway}/{src}", "RULE ORDER": "", "RULE ID": "",
            "RULE": f"{src} -> {dst}",
            "DETAIL": f"{src} (trust: {low}) reaches {dst} (trust: {high}): {what} ({detail})."})
    return findings
