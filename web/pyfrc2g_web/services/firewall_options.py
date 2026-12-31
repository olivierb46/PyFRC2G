"""
Options of an API firewall (stored encrypted in firewalls.config_enc).

One place for the defaults, the validation of the administration form and the translation
into an engine target (config.FIREWALLS entry) and command line arguments. An empty value
means "use the global setting" (Administration > Settings).
"""

import re

CHOICES = {
    "ip_version": ("", "4", "6"),
    "automatic_rules": ("default", "include", "exclude"),
    "policy_mode": ("global", "own", "none"),
    "schedule_mode": ("global", "custom", "manual"),
    "ciso_auto": ("default", "always", "never"),
    "view": ("all", "rules", "zones"),
    "pdf_profile": ("full", "audit", "summary"),
    "rule_numbering": ("auto", "interface", "global"),
    "nfsensei_config": ("running", "candidate"),
    "environment": ("", "production", "pre-production", "staging", "lab"),
}
DEFAULTS = {
    "timeout": None, "interfaces": [], "detected_interfaces": [], "interface_labels": {},
    "ip_version": "", "nat": True, "automatic_rules": "default", "hits": None,
    "wan_interfaces": [], "admin_ports": [], "sensitive_ports": [], "unused_days": None,
    "policy_mode": "global", "policy": "",
    "schedule_mode": "global", "schedule": "", "retention": None,
    "ciso_evidence_id": "", "ciso_folder_id": "", "ciso_changes_evidence_id": "", "ciso_auto": "default",
    "view": "all", "pdf_profile": "full", "rule_numbering": "auto",
    "nfsensei_config": "running", "raster": False, "ordered_graphs": False, "excel": True, "svg": True,
    "description": "", "site": "", "owner": "", "tags": [], "environment": "",
    "zone_levels": "",  # Trust levels of the zones of this firewall, added to (and winning over) the global ones.
    "change_windows": "",  # Maintenance windows (see maintenance_windows.py); empty = the global ones.
}
_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_IFACE = re.compile(r"^[A-Za-z0-9_.:-]{1,32}$")
_TAG = re.compile(r"^[\w .:-]{1,32}$", re.UNICODE)


def options(firewall):
    """Return every option of a firewall record, with defaults filled in."""
    conf = firewall.get("config") or {}
    values = {key: conf.get(key, value) for key, value in DEFAULTS.items()}
    if values["hits"] is None:  # Legacy configs without this option: pfSense used "hits_api", OPNsense was always on.
        values["hits"] = bool(conf.get("hits_api")) if firewall.get("type") == "pfsense" else True
    for key, allowed in CHOICES.items():
        if values[key] not in allowed:
            values[key] = allowed[0]
    return values


def split_list(text):
    return [item.strip() for item in re.split(r"[,\n]+", text or "") if item.strip()]


def ports(text, label, errors):
    """Parse a list of TCP/UDP ports, appending a message to `errors` when invalid."""
    try:
        ports = sorted({int(p) for p in re.split(r"[,\s]+", text or "") if p})
    except ValueError:
        errors.append(f"{label}: numbers separated by commas.")
        return []
    if any(not 0 < p < 65536 for p in ports):
        errors.append(f"{label}: ports between 1 and 65535.")
    return ports


def _number(text, label, errors, low, high):
    text = (text or "").strip()
    if not text:
        return None
    try:
        value = int(text)
    except ValueError:
        errors.append(f"{label}: a number.")
        return None
    if not low <= value <= high:
        errors.append(f"{label}: between {low} and {high}.")
        return None
    return value


def _labels(text, errors):
    """Parse 'opt1=DMZ, opt2 = Guests' into {'opt1': 'DMZ', 'opt2': 'Guests'}."""
    labels = {}
    for item in split_list(text):
        key, sep, value = item.partition("=")
        key, value = key.strip().lower(), value.strip()
        if not sep or not _IFACE.match(key) or not value or len(value) > 40:
            errors.append(f"Interface names: '{item}' is not 'interface=name'.")
            continue
        labels[key] = value
    return labels


def parse_form(form, old, errors, backup=False):
    """Build the options from the firewall form, appending validation messages to `errors`.

    old: options of the stored firewall. backup: the gateway is analysed from a configuration file,
    so there is no API (no interfaces, timeout, hit counters or schedule).
    """
    from pyfrc2g.config import parse_duration

    values = {key: form.get(key, DEFAULTS[key]) for key in CHOICES}
    for key, allowed in CHOICES.items():
        if values[key] not in allowed:
            errors.append(f"Invalid value for {key}.")
            values[key] = allowed[0]

    chosen = [i.strip().lower() for i in form.getlist("interfaces_choice") if i.strip()]
    typed = [i.lower() for i in split_list(form.get("interfaces", ""))]
    interfaces = list(dict.fromkeys(chosen + typed))
    for name in interfaces:
        if not _IFACE.match(name):
            errors.append(f"Interfaces: invalid name '{name}'.")
    wan = [i.lower() for i in split_list(form.get("wan_interfaces", ""))]
    for name in wan:
        if not _IFACE.match(name):
            errors.append(f"Internet-facing interfaces: invalid name '{name}'.")

    schedule = form.get("schedule", "").strip()
    if values["schedule_mode"] == "custom":
        if not schedule:
            errors.append("Schedule: give an interval (30m, 6h, 1d) or choose another mode.")
        else:
            try:
                parse_duration(schedule)
            except ValueError as e:
                errors.append(f"Schedule: {e}")

    policy = form.get("policy", "")
    if values["policy_mode"] == "own":
        from pyfrc2g.analysis.policy import PolicyError, parse_policy

        if not policy.strip():
            errors.append("Compliance policy: paste a policy or choose another mode.")
        else:
            try:
                parse_policy(policy)
            except PolicyError as e:
                errors.append(f"Compliance policy: {e}")

    evidence = form.get("ciso_evidence_id", "").strip()
    if evidence and not _ID.match(evidence):
        errors.append("CISO Assistant evidence id: letters, digits, '-', '_', '.' or ':' only.")
    folder = form.get("ciso_folder_id", "").strip()
    if folder and not _ID.match(folder):
        errors.append("CISO Assistant folder id: letters, digits, '-', '_', '.' or ':' only.")
    changes_evidence = form.get("ciso_changes_evidence_id", "").strip()
    if changes_evidence and not _ID.match(changes_evidence):
        errors.append("CISO Assistant change report evidence id: letters, digits, '-', '_', '.' or ':' only.")
    change_windows = form.get("change_windows", "").strip()[:1000]
    try:
        from pyfrc2g_web.services import maintenance_windows

        maintenance_windows.parse(change_windows)
    except ValueError as e:
        errors.append(f"Maintenance windows: {e}")
    zone_levels = zone_levels_text(form)
    try:
        from pyfrc2g.analysis.zones import parse_lines

        parse_lines(zone_levels)
    except ValueError as e:
        errors.append(f"Trust zones: {e}")
    tags = list(dict.fromkeys(split_list(form.get("tags", ""))))
    if any(not _TAG.match(t) for t in tags):
        errors.append("Tags: letters, digits, spaces, '.', ':', '_' or '-' (32 characters max).")

    values.update(
        timeout=_number(form.get("timeout"), "API timeout", errors, 5, 600),
        interfaces=interfaces,
        detected_interfaces=old.get("detected_interfaces") or [],
        interface_labels=_labels(form.get("interface_labels", ""), errors),
        nat=form.get("nat") == "1",
        hits=old.get("hits", True) if backup else form.get("hits") == "1",
        wan_interfaces=wan,
        admin_ports=ports(form.get("admin_ports"), "Administration ports", errors),
        sensitive_ports=ports(form.get("sensitive_ports"), "Sensitive ports", errors),
        unused_days=_number(form.get("unused_days"), "Unused rules", errors, 1, 3650),
        policy=policy if values["policy_mode"] == "own" else old.get("policy", ""),
        schedule=schedule if values["schedule_mode"] == "custom" else "",
        retention=_number(form.get("retention"), "Analyses kept", errors, 1, 500),
        ciso_evidence_id=evidence,
        ciso_folder_id=folder,
        ciso_changes_evidence_id=changes_evidence,
        raster=form.get("raster") == "1",
        ordered_graphs=form.get("ordered_graphs") == "1",
        excel=form.get("excel") == "1",
        svg=form.get("svg") == "1",
        description=form.get("description", "").strip()[:200],
        site=form.get("site", "").strip()[:64],
        owner=form.get("owner", "").strip()[:64],
        change_windows=change_windows,
        zone_levels=zone_levels,
        tags=tags,
    )
    if backup:
        values.update(interfaces=[], interface_labels={}, timeout=None, schedule_mode="manual", schedule="")
    return values


# ---------------------------------------------------------------------------
# Engine
# ---------------------------------------------------------------------------

def target(firewall, opts):
    """Return the engine target dict (credentials, TLS and per-firewall overrides)."""
    conf = firewall["config"]
    result = {"name": firewall["name"], "type": firewall["type"], "url": conf.get("url"),
              "token": conf.get("token"), "key": conf.get("key"), "secret": conf.get("secret"),
              "interfaces": opts["interfaces"], "verify_ssl": conf.get("verify_ssl"),
              "timeout": opts["timeout"], "interface_labels": opts["interface_labels"],
              "wan_interfaces": opts["wan_interfaces"], "admin_ports": opts["admin_ports"],
              "sensitive_ports": opts["sensitive_ports"], "unused_days": opts["unused_days"],
              "nfsensei_config": opts["nfsensei_config"], "meta": meta(opts)}
    if opts["hits"] and firewall["type"] == "pfsense":
        result["hits"] = "api"
    return result


def backup_target(opts):
    """Return the engine target of a gateway analysed from a configuration file (overrides only)."""
    return {"wan_interfaces": opts["wan_interfaces"], "admin_ports": opts["admin_ports"],
            "sensitive_ports": opts["sensitive_ports"], "unused_days": opts["unused_days"],
            "meta": meta(opts)}


def meta(opts):
    """Return the organisation fields (description, site, owner, tags) shown in the reports."""
    return {"Description": opts["description"], "Site": opts["site"], "Owner": opts["owner"],
            "Tags": ", ".join(opts["tags"])}


def arguments(opts, firewall_type, settings):
    """Return the engine command line arguments for this firewall."""
    args = ["--view", opts["view"], "--pdf-profile", opts["pdf_profile"], "--rule-numbering", opts["rule_numbering"]]
    if opts["ip_version"]:
        args += ["--ip-version", opts["ip_version"]]
    if not opts["nat"]:
        args.append("--no-nat")
    if not opts["hits"]:
        args.append("--no-hits")
    automatic = opts["automatic_rules"]
    if automatic == "exclude" or (automatic == "default" and not settings.get("automatic_rules", True)):
        args.append("--no-automatic-rules")
    if opts["raster"]:
        args.append("--raster")
    if opts["ordered_graphs"]:
        args.append("--ordered-graphs")
    if not opts["excel"]:
        args.append("--no-excel")
    return args


def policy_texts(opts, settings):
    """
    Return the compliance policies (YAML texts) applied to this firewall: the global one (or its
    own), then those of its site and of each of its tags (Administration > Policies).
    The "none" policy mode disables all of them.
    """
    if opts["policy_mode"] == "none":
        return []
    base = opts["policy"] if opts["policy_mode"] == "own" else settings.get("policy") or ""
    texts = [base] if base.strip() else []
    for scoped in settings.get("scoped_policies") or []:
        wanted = opts["site"] if scoped.get("kind") == "site" else opts["tags"]
        if scoped.get("name") and scoped["name"] in ([wanted] if isinstance(wanted, str) else wanted):
            texts.append(scoped.get("policy") or "")
    return texts


def zone_levels_text(form):
    """
    The trust zones of a form as lines "NAME = level". The form has one line per zone (zone_name / zone_level,
    in parallel) and a line to add a zone (zone_new_name / zone_new_level); a plain text field zone_levels is
    accepted too. A zone without a level is left out.
    """
    if "zone_name" not in form and "zone_new_name" not in form:
        return form.get("zone_levels", "").strip()[:3000]
    pairs = list(zip(form.getlist("zone_name"), form.getlist("zone_level")))
    pairs.append((form.get("zone_new_name", ""), form.get("zone_new_level", "")))
    chosen = {}
    for name, level in pairs:
        name, level = name.strip(), level.strip().lower()
        if name and level:
            chosen[name] = level  # The last one wins for the same name.
    return "\n".join(f"{name} = {level}" for name, level in chosen.items())[:3000]


def zone_levels(opts, settings):
    """{zone (lower case): trust level} of a firewall: the global lines, then its own (which win). opts may be None."""
    import fnmatch

    from pyfrc2g.analysis.zones import ZoneError, is_pattern, parse_lines

    parsed = []
    for text in (settings.get("zone_levels"), (opts or {}).get("zone_levels")):
        try:
            parsed.append({name.lower(): level for name, level in parse_lines(text or "").items()})
        except ZoneError:
            parsed.append({})  # Validated when saved; an old invalid text counts as nothing.
    merged, own = parsed
    for pattern in [n for n in own if is_pattern(n)]:
        # A pattern of the firewall's own settings wins over the names written in full in the global ones.
        for name in [n for n in merged if not is_pattern(n) and fnmatch.fnmatchcase(n, pattern)]:
            del merged[name]
    merged.update(own)
    return merged


def schedule_interval(opts, settings):
    """Return the seconds between two scheduled analyses, or None when not scheduled."""
    from pyfrc2g.config import parse_duration

    if opts["schedule_mode"] == "manual":
        return None
    text = opts["schedule"] if opts["schedule_mode"] == "custom" else settings.get("schedule")
    try:
        return parse_duration(text) if (text or "").strip() else None
    except ValueError:
        return None


def ciso_auto(opts, settings):
    if opts["ciso_auto"] == "default":
        return bool(settings.get("ciso_auto"))
    return opts["ciso_auto"] == "always"
