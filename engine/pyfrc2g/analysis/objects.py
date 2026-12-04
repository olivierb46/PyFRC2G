"""
Objects (aliases, hosts, networks, ports) that clutter a rule base: the ones no rule uses and the ones that duplicate
another. A rule uses an object when its raw source, destination or port names it; an object used by a used alias
is used too (nesting). The result is the rows of <FIREWALL>_OBJECTS.csv.
"""

import re
from collections import Counter

OBJECTS_FIELDNAMES = ["NAME", "TYPE", "CONTENT", "DESCRIPTION", "STATUS", "RULES", "DUPLICATE OF"]
_TOKENS = re.compile(r"[,\s]+")


def _tokens(value):
    """Lower case words of a raw rule field or of an alias content (a list, or text with commas / spaces)."""
    if isinstance(value, (list, tuple)):
        value = ",".join(str(v) for v in value)
    return [t.lstrip("!") for t in _TOKENS.split(str(value or "").lower()) if t.strip("!")]


def analyse_objects(rows, alias_details):
    """
    Return one row per object: STATUS is used, used (nested), unused or empty, RULES the number of rules that name
    it, DUPLICATE OF the object with the same type and content that comes first by name. [] without objects.
    """
    if not alias_details:
        return []
    direct = Counter()
    for row in rows:
        named = {t for field in ("_SRC", "_DST", "_PORT") for t in _tokens(row.get(field)) if t in alias_details}
        direct.update(named)
    used = set(direct)
    pending = list(used)
    while pending:  # An alias inside a used alias is used.
        for token in _tokens(alias_details[pending.pop()].get("content")):
            if token in alias_details and token not in used:
                used.add(token)
                pending.append(token)
    groups = {}
    for key, details in alias_details.items():
        content = tuple(sorted(set(_tokens(details.get("content")))))
        if content:
            groups.setdefault((str(details.get("type") or ""), content), []).append(details.get("name") or key)
    first = {}
    for names in groups.values():
        names.sort(key=str.lower)
        for name in names[1:]:
            first[name] = names[0]
    result = []
    for key, details in sorted(alias_details.items(), key=lambda kv: str(kv[1].get("name") or kv[0]).lower()):
        name = str(details.get("name") or key)
        content = details.get("content")
        content = ", ".join(str(c) for c in content) if isinstance(content, (list, tuple)) else str(content or "")
        status = "empty" if not content.strip() else ("used" if key in direct else (
            "used (nested)" if key in used else "unused"))
        result.append({"NAME": name, "TYPE": str(details.get("type") or ""), "CONTENT": content.replace("\n", ", "),
                       "DESCRIPTION": str(details.get("description") or ""), "STATUS": status,
                       "RULES": direct.get(key, 0), "DUPLICATE OF": first.get(name, "")})
    return result
