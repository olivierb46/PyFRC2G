"""
Accepted risks (exceptions file, YAML or JSON).

Example (exceptions.yml):

    exceptions:
      - check: WAN_EXPOSED            # check name of the audit finding (or POLICY:<id>)
        rule: "12"                    # optional: RULE ID or rule summary; empty = every rule
        gateway: fw-paris             # optional: firewall name; empty = every firewall
        reason: Legacy VPN, replaced in Q3
        owner: network team           # optional
        expires: 2026-12-31           # optional (YYYY-MM-DD); after that the finding counts again
        proposed_by: alice            # optional: who asked for the acceptance
        accepted_by: bob              # optional: who approved it
        accepted_on: 2026-06-01       # optional: when (YYYY-MM-DD)

An accepted finding is left out of the audit findings, the severity counts and the risk score.
Reports list it apart (Accepted risks) with its justification, owner, expiry, who proposed and
accepted it, when, and whether it covers this firewall only or all of them.

Two more ways to accept many findings at once (instead of "check"):

      - findings: ["ANY_ANY|ipt-10", "NO_DESCRIPTION|ipt-12"]   # a baseline: the findings of a given day
        reason: Legacy rule base, cleaned up by 2027
        expires: 2027-06-30

      - pattern: {check: NO_DESCRIPTION, interface: GUEST*, contains: legacy, severity: LOW}
        reason: Guest rules are documented in the ticket system

A pattern needs at least one of check (a name or a glob), interface (a glob on the interface), contains (text found in
the rule or the detail) and severity (LOW, MEDIUM or HIGH); all the given conditions must hold. A pattern never accepts
a CRITICAL finding: those are accepted one by one.
"""

import fnmatch
import json
import logging
from datetime import date

from pyfrc2g.analysis.audit import AUDIT_FIELDNAMES

ACCEPTED_FIELDNAMES = AUDIT_FIELDNAMES + ["REASON", "OWNER", "EXPIRES", "PROPOSED BY", "ACCEPTED BY", "ACCEPTED ON",
                                          "SCOPE"]


class ExceptionsError(ValueError):
    pass


def rule_key(finding):
    """Identifier of the rule of a finding: its RULE ID, else its text."""
    return (finding.get("RULE ID") or "").strip() or (finding.get("RULE") or "").strip()


def is_active(exception, today=None):
    expires = exception.get("expires")
    return not expires or str(expires) >= (today or date.today().isoformat())


PATTERN_KEYS = ("check", "interface", "contains", "severity")


def validate_pattern(pattern):
    """Return the cleaned pattern {check, interface, contains, severity}; raise ExceptionsError if it is unsafe."""
    if not isinstance(pattern, dict) or set(pattern) - set(PATTERN_KEYS):
        raise ExceptionsError(f"a pattern has the keys {', '.join(PATTERN_KEYS)}")
    clean = {key: str(pattern.get(key) or "").strip() for key in PATTERN_KEYS}
    clean["severity"] = clean["severity"].upper()
    if clean["severity"] == "CRITICAL":
        raise ExceptionsError("a pattern never accepts CRITICAL findings: accept them one by one")
    if clean["severity"] and clean["severity"] not in ("LOW", "MEDIUM", "HIGH"):
        raise ExceptionsError("severity of a pattern: LOW, MEDIUM or HIGH")
    if any(len(value) > 100 for value in clean.values()):
        raise ExceptionsError("each condition of a pattern: 100 characters at most")
    if clean["check"] == "*":
        clean["check"] = ""
    if not any(clean.values()):
        raise ExceptionsError("a pattern needs at least one condition (check, interface, contains or severity)")
    return {key: value for key, value in clean.items() if value}


def pattern_matches(pattern, finding):
    """True when every condition of the pattern holds for the finding (never for a CRITICAL one)."""
    from pyfrc2g.model.rules import interface_names

    if finding.get("SEVERITY") == "CRITICAL":
        return False
    if pattern.get("check") and not fnmatch.fnmatchcase(finding.get("CHECK") or "", pattern["check"]):
        return False
    if pattern.get("severity") and finding.get("SEVERITY") != pattern["severity"]:
        return False
    if pattern.get("interface") and not any(
            fnmatch.fnmatchcase(name, pattern["interface"].lower()) for name in interface_names(
                finding.get("GATEWAY") or "")):
        return False
    text = f"{finding.get('RULE') or ''} {finding.get('DETAIL') or ''}".lower()
    return not pattern.get("contains") or pattern["contains"].lower() in text


def finding_ref(finding):
    """'CHECK|rule key': how a baseline names a finding."""
    return f"{finding.get('CHECK') or ''}|{rule_key(finding)}"


def matches(exception, finding, gateway):
    """True when the exception covers the finding (the expiry date is not looked at)."""
    if exception.get("gateway") not in (None, "", gateway):
        return False
    if exception.get("findings") is not None:  # A baseline: a list of findings.
        return finding_ref(finding) in exception["findings"]
    if exception.get("pattern"):
        return pattern_matches(exception["pattern"], finding)
    if exception.get("check") != finding.get("CHECK"):
        return False
    key = (exception.get("rule") or "").strip()
    return not key or key in ((finding.get("RULE ID") or "").strip(), (finding.get("RULE") or "").strip())


def split(findings, exceptions, gateway, today=None):
    """Return (active findings, accepted findings with the ACCEPTED_FIELDNAMES details) for a firewall."""
    active, accepted = [], []
    for finding in findings:
        exception = next((e for e in exceptions if is_active(e, today) and matches(e, finding, gateway)), None)
        if exception is None:
            active.append(finding)
        else:
            accepted.append(dict(finding, REASON=exception.get("reason") or "", OWNER=exception.get("owner") or "",
                                 EXPIRES=str(exception.get("expires") or ""),
                                 **{"PROPOSED BY": exception.get("proposed_by") or "",
                                    "ACCEPTED BY": exception.get("accepted_by") or "",
                                    "ACCEPTED ON": str(exception.get("accepted_on") or "")[:10],
                                    "SCOPE": "this firewall" if exception.get("gateway") else "all firewalls"}))
    return active, accepted


def parse_exceptions(text):
    """Parse and validate the text of an exceptions file; raise ExceptionsError if invalid."""
    try:
        import yaml

        data = yaml.safe_load(text) or {}
    except ImportError:
        data = json.loads(text or "{}")
    except Exception as e:
        raise ExceptionsError(f"invalid file: {e}") from e
    items = data.get("exceptions") if isinstance(data, dict) else None
    if not isinstance(items, list):
        raise ExceptionsError("expected a list under 'exceptions:'")
    result = []
    for number, item in enumerate(items, 1):
        many = isinstance(item, dict) and (item.get("findings") is not None or item.get("pattern") is not None)
        if not isinstance(item, dict) or not (many or str(item.get("check") or "").strip()):
            raise ExceptionsError(f"exception {number}: 'check' is required (or 'findings' / 'pattern')")
        if not str(item.get("reason") or "").strip():
            raise ExceptionsError(f"exception {number}: 'reason' is required (justify the accepted risk)")
        expires = str(item.get("expires") or "").strip()
        try:
            if expires:
                date.fromisoformat(expires)
        except ValueError as e:
            raise ExceptionsError(f"exception {number}: 'expires' must be YYYY-MM-DD") from e
        findings = pattern = None
        if item.get("findings") is not None:
            if not isinstance(item["findings"], list) or not all(isinstance(f, str) and "|" in f
                                                                 for f in item["findings"]):
                raise ExceptionsError(f"exception {number}: 'findings' is a list of 'CHECK|rule' texts")
            findings = [str(f) for f in item["findings"]]
        if item.get("pattern") is not None:
            try:
                pattern = validate_pattern(item["pattern"])
            except ExceptionsError as e:
                raise ExceptionsError(f"exception {number}: {e}") from e
        result.append({"check": str(item.get("check") or ("BASELINE" if findings is not None else "PATTERN")).strip(),
                       "findings": findings, "pattern": pattern, "rule": str(item.get("rule") or "").strip(),
                       "gateway": str(item.get("gateway") or "").strip(), "reason": str(item["reason"]).strip(),
                       "owner": str(item.get("owner") or "").strip(), "expires": expires,
                       "proposed_by": str(item.get("proposed_by") or "").strip(),
                       "accepted_by": str(item.get("accepted_by") or "").strip(),
                       "accepted_on": str(item.get("accepted_on") or "").strip()[:10]})
    return result


def load_exceptions(path):
    with open(path, encoding="utf-8") as f:
        items = parse_exceptions(f.read())
    logging.info(f"✓ Loaded {len(items)} accepted risk(s) from {path}")
    return items
