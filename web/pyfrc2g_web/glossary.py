"""
Contextual help: a small "?" next to a term of the interface. It carries a one-line explanation (tooltip) and leads
to the matching chapter of the documentation (the "How it works" page).
"""

from flask import url_for
from markupsafe import Markup, escape

# key -> (explanation, anchor of the heading in docs/how-it-works.md)
TERMS = {
    "score": ("The risk score: 0 (nothing found) to 100, from the severity of the findings.", "5-the-risk-score"),
    "zones": ("Trust levels of your zones: a rule from a low-trust zone to a more trusted one is reported.",
              "trust-zones"),
    "findings": ("What the audit found in the rules: severity, check and the rule concerned.", "4-audit-findings"),
    "accepted_risk": ("A finding you accept on purpose, with a reason, an owner and an end date.",
                      "7-accepted-risks-exceptions"),
    "hits": ("Hit counters: how many packets each rule matched, to find rules nobody uses.",
             "9-rule-usage-hit-counters"),
    "changes": ("The rules added, modified or removed since the previous analysis.", "10-changes"),
    "compare": ("Differences between two analyses, or between a firewall and a reference.", "11-comparing"),
    "reports": ("The reports: PDF, Excel and HTML, for a technical, management or audit reader.", "12-the-reports"),
    "remediation": ("Findings that somebody fixes: owner, due date and comments. The analyses confirm the fix.",
                    "remediation-simulation-owners"),
    "cleanup": ("Rules and objects that can usually be removed: unused, shadowed, duplicated, disabled.",
                "rule-review-cleanup-flow-search-compliance"),
    "compliance": ("Your rules measured against frameworks (ISO 27001, CIS, ANSSI...).", "compliance-frameworks"),
    "notifications": ("Alerts and scheduled reports by e-mail, Slack, Teams or webhook.",
                      "notifications-and-scheduled-reports"),
    "recertification": ("The owner of a rule says whether it is still needed; a kept rule counts as reviewed.",
                        "rule-review-cleanup-flow-search-compliance"),
    "targets": ("The risk score a site or an environment must stay under.", "5-the-risk-score"),
    "signed_export": ("The event log of a period, signed so that nobody can change it unnoticed.",
                      "15-security-and-data"),
    "reference": ("A firewall taken as the model: the others are compared with it.", "11-comparing"),
}


def tip(key):
    """The "?" link of a term (empty for an unknown key)."""
    if key not in TERMS:
        return Markup("")
    text, anchor = TERMS[key]
    # A literal template: Markup.format escapes every argument.
    return Markup('<a class="tip" href="{}#{}" title="{}" aria-label="Help: {}">?</a>').format(  # nosec B704
        url_for("main.help_page"), anchor, text, escape(text))
