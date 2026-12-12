"""
Findings as standard files: SARIF 2.1.0 (CI, code scanning tools, DefectDojo, GitHub / GitLab security tabs) and
OSCAL assessment results (GRC tools). Both are built from the audit findings only, from plain data, so that the web
application can produce them from a stored analysis.
"""

import hashlib
import json
import uuid

_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}
_NS = uuid.UUID("6f1c2b84-3d0e-4a57-9d52-5e0e8a7a1c11")  # Fixed: the same finding keeps the same identifier.


def _fingerprint(finding):
    text = "|".join(str(finding.get(k) or "") for k in ("CHECK", "GATEWAY", "RULE ID", "RULE ORDER", "RULE", "DETAIL"))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sarif_document(findings, gateway, generated_at="", version=""):
    """SARIF 2.1.0 document (dict). The rules are the checks; a firewall rule is a logical location."""
    checks = {}
    for f in findings:
        checks.setdefault(f["CHECK"], f)
    rules = [{
        "id": check,
        "name": check,
        "shortDescription": {"text": check.replace("_", " ").replace(":", ": ").capitalize()},
        "fullDescription": {"text": str(first.get("DETAIL") or check)[:300]},
        "defaultConfiguration": {"level": _LEVEL.get(first["SEVERITY"], "note")},
        "properties": {"security-severity": _SCORE.get(first["SEVERITY"], "3.0"), "tags": ["firewall"]},
    } for check, first in checks.items()]
    index = {check: i for i, check in enumerate(checks)}
    results = []
    for f in findings:
        name = f.get("GATEWAY") or gateway
        order = f.get("RULE ORDER")
        results.append({
            "ruleId": f["CHECK"],
            "ruleIndex": index[f["CHECK"]],
            "level": _LEVEL.get(f["SEVERITY"], "note"),
            "message": {"text": f"{f.get('RULE') or name}: {f.get('DETAIL') or f['CHECK']}"},
            "locations": [{"logicalLocations": [{
                "name": f.get("RULE") or name,
                "fullyQualifiedName": f"{name}/#{order}" if order else name,
                "kind": "member"}]}],
            "partialFingerprints": {"pyfrc2g/v1": _fingerprint(f)},
            "properties": {"severity": f["SEVERITY"], "gateway": name, "ruleOrder": order or "",
                           "ruleId": f.get("RULE ID") or ""},
        })
    run = {"tool": {"driver": {"name": "PyFRC2G", "version": version, "informationUri":
                               "https://github.com/olivierb46/PyFRC2G", "rules": rules}},
           "automationDetails": {"id": f"pyfrc2g/{gateway}/"}, "results": results,
           "properties": {"gateway": gateway, "generated": generated_at}}
    return {"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": [run]}


def oscal_document(findings, gateway, generated_at="", version=""):
    """OSCAL 1.1 assessment-results (dict): one result, one finding and one observation per audit finding."""
    def uid(*parts):
        return str(uuid.uuid5(_NS, "|".join(str(p) for p in parts)))

    stamp = (generated_at or "").replace(" ", "T")
    stamp = f"{stamp}+00:00" if stamp and len(stamp) == 19 else (stamp or "1970-01-01T00:00:00+00:00")
    observations, oscal_findings = [], []
    for f in findings:
        key = _fingerprint(f)
        obs = uid("obs", key)
        observations.append({
            "uuid": obs, "title": f"{f['CHECK']}: {f.get('RULE') or f.get('GATEWAY') or gateway}",
            "description": str(f.get("DETAIL") or f["CHECK"]), "methods": ["EXAMINE"], "collected": stamp,
            "props": [{"name": "severity", "value": f["SEVERITY"]},
                      {"name": "gateway", "value": str(f.get("GATEWAY") or gateway)},
                      {"name": "rule-order", "value": str(f.get("RULE ORDER") or "")},
                      {"name": "rule-id", "value": str(f.get("RULE ID") or "")}]})
        oscal_findings.append({
            "uuid": uid("finding", key), "title": f"{f['CHECK']} ({f['SEVERITY']})",
            "description": str(f.get("DETAIL") or f["CHECK"]),
            "target": {"type": "objective-id", "target-id": f["CHECK"],
                       "status": {"state": "not-satisfied"}},
            "related-observations": [{"observation-uuid": obs}]})
    return {"assessment-results": {
        "uuid": uid("ar", gateway, stamp),
        "metadata": {"title": f"PyFRC2G firewall audit - {gateway}", "last-modified": stamp,
                     "version": version or "1", "oscal-version": "1.1.2"},
        "import-ap": {"href": "#pyfrc2g-assessment-plan"},
        "results": [{
            "uuid": uid("result", gateway, stamp), "title": f"Audit of {gateway}",
            "description": f"{len(findings)} finding(s) of the rule audit of {gateway}.",
            "start": stamp,
            "reviewed-controls": {"control-selections": [{"include-all": {}}]},
            "observations": observations, "findings": oscal_findings}]}}


def write_sarif_files(report, out, host, version=""):
    """Write <host>_AUDIT.sarif and <host>_OSCAL.json; return the two paths."""
    import os

    sarif = os.path.join(out, f"{host}_AUDIT.sarif")
    oscal = os.path.join(out, f"{host}_OSCAL.json")
    for path, doc in ((sarif, sarif_document(report.audit, report.gateway_name, report.generated_at, version)),
                      (oscal, oscal_document(report.audit, report.gateway_name, report.generated_at, version))):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, ensure_ascii=False)
    return sarif, oscal
