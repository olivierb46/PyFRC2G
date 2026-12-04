"""
Global search: one query over what the user may see (firewalls, rules, NAT rules, findings, accepted risks,
aliases and objects, accepted-risk decisions, remediation items), on the latest analysis of each firewall.

Every word of the query must appear (case-insensitive) in the text of an item. The caller passes only the
firewalls the user may see: nothing outside the scope is ever read. The accepted risks (a global page) are searched
only for a user allowed to open it (allow_exceptions).
"""

import logging
import re

MAX_QUERY = 100
MAX_WORDS = 6
PER_SECTION = 25

SECTIONS = (("pages", "Pages"), ("firewalls", "Firewalls"), ("rules", "Rules"), ("nat", "NAT rules"),
            ("findings", "Findings"),
            ("accepted", "Accepted findings"), ("aliases", "Aliases and objects"),
            ("exceptions", "Accepted risks"), ("remediation", "Remediation"))


def words(query):
    return (query or "").strip()[:MAX_QUERY].lower().split()[:MAX_WORDS]


# A well-known service name also finds its port ("ssh" finds a rule on port 22), whole numbers only: the 22 of
# 10.0.22.1 is not the port.
SERVICES = {"ssh": 22, "telnet": 23, "smtp": 25, "dns": 53, "http": 80, "https": 443, "ntp": 123, "snmp": 161,
            "ldap": 389, "ldaps": 636, "smb": 445, "rdp": 3389, "vnc": 5900, "mysql": 3306, "postgres": 5432,
            "postgresql": 5432, "mssql": 1433, "redis": 6379, "syslog": 514, "imap": 143, "imaps": 993,
            "pop3": 110, "ftp": 21, "ipsec": 500, "openvpn": 1194, "wireguard": 51820}


def _has_term(text, term):
    if term in text:
        return True
    port = SERVICES.get(term)
    return port is not None and re.search(rf"(?<![\d.]){port}(?![\d.])", text) is not None


def _matches(terms, *values):
    text = " ".join(str(v) for v in values if v not in (None, "")).lower()
    return all(_has_term(text, term) for term in terms)


class _Results:
    def __init__(self):
        self.sections = {key: {"total": 0, "hits": []} for key, _ in SECTIONS}

    def add(self, section, hit):
        entry = self.sections[section]
        entry["total"] += 1
        if len(entry["hits"]) < PER_SECTION:
            entry["hits"].append(hit)


# Pages of the application: (endpoint, name, what it is for + keywords, who may open it). "manage" = administrator,
# "audit" = auditor or more, not limited to some firewalls; None = everybody signed in.
PAGES = (
    ("main.dashboard", "Dashboard", "firewalls cards score environment site tag export", None),
    ("main.uploads", "Configuration files", "upload analyse backup config.xml stored files quota", None),
    ("main.runs", "Analyses", "runs journal log history", None),
    ("main.compare", "Compare", "two firewalls two analyses differences carp before after", None),
    ("main.remediation_list", "Remediation", "findings assigned due date follow-up fix", None),
    ("main.trends", "Trends", "score evolution history charts", None),
    ("main.inbox_page", "Inbox", "notifications bell unread events to do changes expiring", "unrestricted"),
    ("main.executive_report", "Executive report", "management summary direction pdf print kpi sites", None),
    ("main.change_review", "Change review", "validate reject rule changes added modified removed ticket", None),
    ("main.flows", "Flow search", "can a reach b port reachability", None),
    ("main.simulate_rule", "Simulate a rule", "new rule impact change request", None),
    ("main.compliance", "Compliance", "iso 27001 cis nis2 pci dss dora soc2 hipaa frameworks controls attest", None),
    ("main.compliance_frameworks", "Compliance frameworks", "import export pack duplicate new framework controls scope",
     "manage"),
    ("main.owners_view", "Owners", "rules owner responsible review", None),
    ("main.help_page", "How it works", "documentation help manual", None),
    ("main.account", "My account", "password two-factor mfa totp api tokens profile", None),
    ("admin.firewalls", "API firewalls", "add firewall pfsense opnsense nfsensei api key credentials", "manage"),
    ("admin.settings", "Settings", "schedule retention audit ports wan policy global", "manage"),
    ("admin.policies", "Policies", "compliance policy site tag", "manage"),
    ("admin.policy_library", "Policy library", "ready-made policies rdp ssh guest dmz segmentation add", "manage"),
    ("admin.ciso", "CISO Assistant", "evidence folder send report", "manage"),
    ("admin.notifications", "Notifications", "alerts email slack teams webhook scheduled reports digest", "manage"),
    ("admin.users", "Users", "accounts roles scope mfa reset password disable inactive review sso", "manage"),
    ("admin.sessions", "Sessions", "signed in revoke devices", "manage"),
    ("admin.tokens", "API tokens", "rest api bearer token", "manage"),
    ("admin.exceptions", "Accepted risks", "exceptions approve reject renew unused expiry four eyes", "audit"),
    ("admin.exception_history", "Accepted risks history", "decisions trail renewals removals", "audit"),
    ("admin.events", "Event log", "audit log sign-in events siem export", "audit"),
    ("admin.backup", "Backup & keys", "backup restore encryption key rotation", "manage"),
)


def pages(query, allowed):
    """Pages matching the query that the user may open; `allowed(permission)` says what they may do."""
    terms = words(query)
    found = []
    for endpoint, name, keywords, needs in PAGES:
        if (needs is None or allowed(needs)) and terms and _matches(terms, name, keywords):
            found.append({"endpoint": endpoint, "gateway": None, "tab": "", "title": name, "text": keywords})
    return found


def _text(value):
    return value if isinstance(value, str) else str(value)


def _search_analysis(results, terms, gw, data):
    """Add the hits of one stored analysis (the values are read defensively: stored data may vary by firewall)."""
    name = gw["name"]
    for rule in (r for r in data.get("rules") or [] if isinstance(r, dict)):
        if _matches(terms, *rule.values()):
            results.add("rules", {"gateway": name, "tab": "rules",
                                  "title": f"#{rule.get('RULE ORDER', '')} {rule.get('ACTION', '')} "
                                           f"{rule.get('GATEWAY', '')}",
                                  "text": f"{rule.get('SOURCE', '')} → {rule.get('DESTINATION', '')} "
                                          f"{rule.get('PROTOCOL', '')}/{rule.get('PORT', '')} "
                                          f"{rule.get('COMMENT', '')}".strip()})
    for nat in (n for n in data.get("nat") or [] if isinstance(n, dict)):
        if _matches(terms, *nat.values()):
            results.add("nat", {"gateway": name, "tab": "nat", "title": f"{nat.get('TYPE', '')} "
                                                                        f"{nat.get('INTERFACE', '')}",
                                "text": f"{nat.get('SOURCE', '')} → {nat.get('DESTINATION', '')} → "
                                        f"{nat.get('TARGET', '')} {nat.get('COMMENT', '')}".strip()})
    for section, key in (("findings", "audit"), ("accepted", "accepted")):
        for finding in (f for f in data.get(key) or [] if isinstance(f, dict)):
            if _matches(terms, *finding.values()):
                results.add(section, {"gateway": name, "tab": "audit",
                                      "title": f"{finding.get('SEVERITY', '')} {finding.get('CHECK', '')}",
                                      "text": f"{finding.get('RULE', '')} {finding.get('DETAIL', '')}".strip()})
    aliases = ((data.get("maps") or {}).get("alias_details") or {})
    for key, alias in aliases.items():
        alias = alias if isinstance(alias, dict) else {"name": key, "content": alias}
        if _matches(terms, alias.get("name"), alias.get("type"), alias.get("content"), alias.get("description")):
            results.add("aliases", {"gateway": name, "tab": "rules", "title": _text(alias.get("name", key)),
                                    "text": f"{alias.get('type', '')}: {alias.get('content', '')} "
                                            f"{alias.get('description', '')}".strip()})


def run(db, gateways, query, allow_exceptions=False):
    """
    Return (sections, info): sections = {section: {"total", "hits": [{"gateway", "tab", "title", "text"}]}},
    info = {"searched": firewalls with an analysis, "skipped": names of the ones that could not be read}.
    """
    terms = words(query)
    results = _Results()
    info = {"searched": 0, "skipped": []}
    if not terms:
        return results.sections, info
    names = {gw["name"] for gw in gateways}
    for gw in gateways:
        if _matches(terms, gw["name"], gw.get("site"), " ".join(gw.get("tags") or []), gw.get("description"),
                    gw.get("owner"), gw.get("environment"), gw.get("gateway_type")):
            results.add("firewalls", {"gateway": gw["name"], "tab": "overview", "title": gw["name"],
                                      "text": " · ".join(str(x) for x in (gw.get("environment"), gw.get("site"),
                                                                           gw.get("description")) if x)})
        analyses = db.analyses(gw["id"])
        if not analyses:
            continue
        info["searched"] += 1
        try:
            _search_analysis(results, terms, gw, db.analysis(analyses[0]["id"])["data"])
        except Exception as e:  # One unreadable analysis must not break the search of the others.
            logging.warning(f"web: search skipped {gw['name']}: {e.__class__.__name__}: {e}")
            info["skipped"].append(gw["name"])
    for e in db.exceptions() if allow_exceptions else ():
        if _matches(terms, e["check_name"], e.get("rule_key"), e.get("reason"), e.get("owner"), e.get("gateway"),
                    e.get("username"), e.get("status")):
            results.add("exceptions", {"gateway": e.get("gateway"), "tab": "",
                                       "title": f"{e['check_name']} ({e.get('status', 'approved')})",
                                       "text": f"{e.get('gateway') or 'all firewalls'}: {e.get('reason', '')}"})
    for item in db.remediations(names):
        if _matches(terms, item["gateway"], item["check_name"], item["rule_key"], item.get("summary"),
                    item.get("assignee"), item.get("note"), item["status"]):
            results.add("remediation", {"gateway": item["gateway"], "tab": "audit",
                                        "title": f"{item['check_name']} ({item['status']})",
                                        "text": f"{item.get('assignee') or 'unassigned'}: {item.get('summary', '')}"})
    return results.sections, info
