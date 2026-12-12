"""Findings of a stored analysis as SARIF / OSCAL (the engine builds the documents from plain data)."""

import json

from pyfrc2g import __version__ as engine_version
from pyfrc2g.outputs.sarif import oscal_document, sarif_document

FORMATS = ("sarif", "oscal")


def build(fmt, gateway, data):
    """(content, mimetype, file name) of the findings of an analysis (accepted risks are not part of them)."""
    findings = data.get("audit") or []
    generated = data.get("generated") or ""
    if fmt == "sarif":
        document, mime, suffix = sarif_document(findings, gateway, generated, engine_version), \
            "application/sarif+json", "sarif"
    else:
        document, mime, suffix = oscal_document(findings, gateway, generated, engine_version), \
            "application/json", "oscal.json"
    safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in gateway)[:80] or "firewall"
    return json.dumps(document, indent=2, ensure_ascii=False), mime, f"{safe}.{suffix}"
