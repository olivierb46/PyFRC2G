"""
Administration pages: API firewalls, settings, CISO Assistant, users, event log, sessions,
notifications, backup, policies and accepted risks. Most require the admin role (see each
route's permission). Secrets are never sent back to the browser: an empty secret field keeps
the stored value.
"""

import functools
import json
import os
import re
import time

from flask import (
    Blueprint,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)
from sqlalchemy.exc import IntegrityError

from pyfrc2g_web import csv_sanitizer, security
from pyfrc2g_web.security import admin_required, permission_required
from pyfrc2g_web.services import account_review, firewall_access, firewall_options
from pyfrc2g_web.services.firewall_options import ports

bp = Blueprint("admin", __name__, url_prefix="/admin")

FIREWALL_TYPES = (("pfsense", "pfSense (REST API v2)"), ("opnsense", "OPNsense"), ("nfsensei", "nfSensei"))
SECRET_FIELDS = ("token", "key", "secret")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")


def db():
    return current_app.db


# ---------------------------------------------------------------------------
# Firewalls
# ---------------------------------------------------------------------------

@bp.route("/firewalls")
@admin_required
def firewalls():
    """List the API firewalls."""
    from pyfrc2g_web.services import firewall_options

    items = db().firewalls()
    gateways = {gw["firewall_id"]: gw for gw in db().gateways() if gw["firewall_id"]}
    return render_template("admin/firewalls.html", firewalls=items, gateways=gateways,
                           options={f["id"]: firewall_options.options(f) for f in items},
                           schedule=db().settings().get("schedule"))


def _firewall_form(existing=None):
    """Validate the firewall form. Returns (name, type, enabled, config, errors)."""
    from pyfrc2g_web.services import firewall_options

    form = request.form
    name = form.get("name", "").strip()
    gateway_type = form.get("type", "")
    errors = []
    if not _NAME.match(name):
        errors.append("Name: letters, digits, '.', '_' or '-' (64 characters max).")
    if gateway_type not in dict(FIREWALL_TYPES):
        errors.append("Unknown firewall type.")
    url = form.get("url", "").strip().rstrip("/")
    if not re.match(r"^https?://[^\s/]+", url):
        errors.append("URL must start with https:// (or http://).")
    old = (existing or {}).get("config", {})
    old_options = firewall_options.options(existing) if existing else dict(firewall_options.DEFAULTS)
    config = {
        "url": url,
        "verify_ssl": form.get("verify_ssl") == "1",
        "ca_pem": form.get("ca_pem", "").strip() or ("" if form.get("ca_clear") else old.get("ca_pem", "")),
    }
    for field in SECRET_FIELDS:
        value = form.get(field, "").strip()
        config[field] = value or old.get(field, "")
    config.update(firewall_options.parse_form(form, old_options, errors))
    if config["ca_pem"] and "BEGIN CERTIFICATE" not in config["ca_pem"]:
        errors.append("CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----).")
    if gateway_type in ("pfsense", "nfsensei") and not config["token"]:
        errors.append(f"{'pfSense' if gateway_type == 'pfsense' else 'nfSensei'} needs an API key.")
    if gateway_type == "opnsense" and not (config["key"] and config["secret"]):
        errors.append("OPNsense needs an API key and secret.")
    return name, gateway_type, form.get("enabled") == "1", config, errors


def _firewall_view(existing):
    """Values shown by the firewall form (secrets replaced by 'stored' flags)."""
    from pyfrc2g_web.services import firewall_options

    if not existing:
        return None
    conf = existing["config"]
    view = firewall_options.options(existing)
    view.update(id=existing.get("id"), name=existing["name"], type=existing["type"],
                enabled=existing["enabled"], url=conf.get("url", ""), verify_ssl=conf.get("verify_ssl"),
                has_ca=bool(conf.get("ca_pem")), has={field: bool(conf.get(field)) for field in SECRET_FIELDS})
    detected = {i["id"]: i["name"] for i in view["detected_interfaces"]}
    view["extra_interfaces"] = [i for i in view["interfaces"] if i not in detected]
    return view


def _gateway_of(firewall_id):
    """Return the gateway analysed from this API firewall, if any."""
    return next((gw for gw in db().gateways() if gw["firewall_id"] == firewall_id), None)


@bp.route("/firewalls/new", methods=["GET", "POST"])
@bp.route("/firewalls/<int:firewall_id>", methods=["GET", "POST"])
@admin_required
def firewall(firewall_id=None):
    """Add or edit an API firewall, optionally testing the connection or starting an analysis."""
    existing = db().firewall(firewall_id) if firewall_id else None
    if firewall_id and existing is None:
        abort(404)
    test = None
    if request.method == "POST":
        name, gateway_type, enabled, config, errors = _firewall_form(existing)
        duplicate = next((f for f in db().firewalls() if f["name"] == name and f["id"] != firewall_id), None)
        if duplicate:
            errors.append(f"A firewall named {name} already exists.")
        if not errors:
            previous_zones = ((existing or {}).get("config") or {}).get("zone_levels", "")
            saved = db().save_firewall(firewall_id, name, gateway_type, enabled, config)
            if (config.get("zone_levels") or "") != previous_zones:
                apply_zone_levels({name}, g.user["id"])
                flash("Trust zones applied: the findings are updated, the reports are being regenerated.", "ok")
            gateway = _gateway_of(saved)
            if gateway:  # The evidence / folder ids of the firewall are also the ones of its analyses.
                db().set_gateway_evidence(gateway["id"], config["ciso_evidence_id"], config["ciso_folder_id"])
            db().add_event(g.user["username"], "firewall updated" if firewall_id else "firewall added", name)
            if not config.get("verify_ssl") and not config.get("ca_pem"):
                db().add_event(g.user["username"], "tls verification off", name)
            if request.form.get("analyse") == "1" and enabled:
                flash(f"Firewall {name} saved (credentials encrypted).", "ok")
                run_id = current_app.runner.submit("manual", f"API analysis of {name}",
                                                   [{"kind": "api", "firewall_id": saved, "force": True}],
                                                   g.user["id"])
                return redirect(url_for("main.run", run_id=run_id))
            if request.form.get("test") != "1":
                flash(f"Firewall {name} saved (credentials encrypted).", "ok")
                return redirect(url_for("admin.firewalls"))
            from pyfrc2g_web.jobs import test_firewall

            stored = db().firewall(saved)
            ok, lines, detected = test_firewall(stored, db().settings(), os.path.join(current_app.data_dir, "tmp"))
            if detected:
                stored["config"]["detected_interfaces"] = detected
                db().save_firewall(saved, stored["name"], stored["type"], stored["enabled"], stored["config"])
            db().add_event(g.user["username"], "firewall connection test", f"{name}: {'ok' if ok else 'failed'}")
            test = {"ok": ok, "lines": lines}
            existing = db().firewall(saved)
            firewall_id = saved
        else:
            for error in errors:
                flash(error, "error")
            existing = {"id": firewall_id, "name": name, "type": gateway_type, "enabled": enabled, "config": config}
    from pyfrc2g_web.services import zones

    settings = db().settings()
    gateway = _gateway_of(existing["id"]) if existing and existing.get("id") else None
    zone_rows = zones.rows(firewall_options.options(existing)["zone_levels"] if existing else "",
                           zones.known(db(), [gateway]) if gateway else {})
    return render_template("admin/firewall_form.html", fw=_firewall_view(existing), types=FIREWALL_TYPES,
                           test=test, settings=settings, zone_rows=zone_rows,
                           inherited=zones.inherited(settings, zone_rows))


@bp.route("/firewalls/<int:firewall_id>/delete", methods=["POST"])
@admin_required
def delete_firewall(firewall_id):
    """Delete an API firewall; its stored analyses are kept."""
    existing = db().firewall(firewall_id)
    if existing is None:
        abort(404)
    db().delete_firewall(firewall_id)
    db().add_event(g.user["username"], "firewall deleted", existing["name"])
    flash(f"Firewall {existing['name']} deleted (its analyses are kept).", "ok")
    return redirect(url_for("admin.firewalls"))


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

def apply_zone_levels(names, user_id):
    """
    Apply changed trust zones at once: the ZONE_TRUST findings are computed again from the stored zone matrices
    (dashboard, score) and the reports are regenerated in the background. Return the run id, or None.
    """
    from pyfrc2g_web.services import accepted_risks as accepted
    from pyfrc2g_web.services import zones

    zones.refresh(db(), names)
    return accepted.regenerate(current_app, db(), names, user_id, "Reports updated for the trust zones")


@bp.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    """Global settings: schedule, retention, analysis thresholds and compliance policy."""
    from pyfrc2g.analysis.policy import PolicyError, parse_policy
    from pyfrc2g.analysis.zones import ZoneError, parse_lines
    from pyfrc2g.config import parse_duration

    from pyfrc2g_web.services import zones

    values = db().settings()
    previous_zones = values.get("zone_levels") or ""
    if request.method == "POST":
        form, errors = request.form, []
        schedule = form.get("schedule", "").strip()
        if schedule:
            try:
                parse_duration(schedule)
            except ValueError as e:
                errors.append(f"Schedule: {e}")
        try:
            retention = max(1, min(500, int(form.get("retention", "30"))))
            unused_days = max(1, int(form.get("unused_days", "30")))
            parallel_fetch = max(1, min(16, int(form.get("parallel_fetch", "4"))))
        except ValueError:
            errors.append("Retention, unused days and parallel readings must be numbers.")
            retention, unused_days = values["retention"], values["unused_days"]
            parallel_fetch = values["parallel_fetch"]
        policy = form.get("policy", "")
        if policy.strip():
            try:
                count = len(parse_policy(policy))
            except PolicyError as e:
                errors.append(f"Compliance policy: {e}")
        new = {
            "schedule": schedule, "retention": retention, "unused_days": unused_days,
            "parallel_fetch": parallel_fetch,
            "wan_interfaces": [i.strip() for i in form.get("wan_interfaces", "").split(",") if i.strip()] or ["wan"],
            "admin_ports": ports(form.get("admin_ports", ""), "Administration ports", errors),
            "sensitive_ports": ports(form.get("sensitive_ports", ""), "Sensitive ports", errors),
            "verify_ssl": form.get("verify_ssl") == "1", "policy": policy,
            "automatic_rules": form.get("automatic_rules") == "1",
            "change_windows": form.get("change_windows", "").strip()[:1000],
            "zone_levels": firewall_options.zone_levels_text(form),
            "zone_policy": form.get("zone_policy", "").strip()[:20000],
            "org_name": form.get("org_name", "").strip()[:60],
        }
        from pyfrc2g_web.services import sla

        try:
            new["sla_days"] = sla.parse(form)
        except ValueError as e:
            errors.append(str(e))
        for key, label, default in (("recert_remind_days", "Recertification reminder", 7),
                                    ("recert_escalate_days", "Recertification escalation", 14)):
            try:
                new[key] = max(0, min(365, int(form.get(key, str(default)) or 0)))
            except ValueError:
                errors.append(f"{label}: a number of days (0 = never).")
        tsa = form.get("tsa_url", "").strip()[:300]
        if tsa:
            from pyfrc2g_web.services import notify

            try:
                notify.check_url("webhook", tsa, current_app.db.notifier.cfg)
            except (notify.NotifyError, AttributeError) as e:
                errors.append(f"Timestamp authority: {e}")
        new["tsa_url"] = tsa
        new["audit_export_enabled"] = form.get("audit_export_enabled") == "1"
        new["audit_export_channel"] = form.get("audit_export_channel", "").strip()[:80]
        recipients = form.get("audit_export_recipients", "").strip()[:500]
        if recipients:
            from pyfrc2g_web.services import notify

            try:
                notify.parse_recipients(recipients, current_app.db.notifier.cfg)
            except (notify.NotifyError, AttributeError) as e:
                errors.append(f"Signed export recipients: {e}")
        new["audit_export_recipients"] = recipients
        from pyfrc2g_web.services import branding as brand

        try:
            new["org_accent"] = "" if form.get("reset_accent") == "1" else brand.clean_accent(form.get("org_accent"))
        except brand.BrandingError as e:
            errors.append(str(e))
        upload = request.files.get("org_logo")
        if form.get("remove_logo") == "1":
            new.update(org_logo="", org_logo_type="png")
        elif upload and upload.filename:
            from pyfrc2g_web.services import branding

            try:
                content, kind = branding.check_logo(upload.read(branding.MAX_LOGO_BYTES + 1))
                new.update(org_logo=branding.encode(content), org_logo_type=kind)
            except branding.BrandingError as e:
                errors.append(str(e))
        try:
            parse_lines(new["zone_levels"])
        except ZoneError as e:
            errors.append(f"Trust zones: {e}")
        if new["zone_policy"]:
            from pyfrc2g.analysis.zonepolicy import ZonePolicyError, parse_zone_policy

            try:
                parse_zone_policy(new["zone_policy"])
            except ZonePolicyError as e:
                errors.append(f"Target zone policy: {e}")
        try:
            from pyfrc2g_web.services import maintenance_windows

            maintenance_windows.parse(new["change_windows"])
        except ValueError as e:
            errors.append(f"Maintenance windows: {e}")
        if errors:
            for error in errors:
                flash(error, "error")
            values.update(new)
        else:
            db().save_settings(new)
            db().add_event(g.user["username"], "settings updated")
            message = "Settings saved."
            if policy.strip():
                message += f" Compliance policy: {count} rule(s)."
            run_id = None
            if new["zone_levels"] != previous_zones.strip():
                run_id = apply_zone_levels(None, g.user["id"])
                message += " Trust zones applied to the stored analyses" \
                           + ("; the reports are being regenerated." if run_id else ".")
            flash(message, "ok")
            return redirect(url_for("main.run", run_id=run_id) if run_id else url_for("admin.settings"))
    from pyfrc2g_web.services import sla

    return render_template("admin/settings.html", s=values,
                           sla_rows=[(sv, sla.days(values, sv)) for sv in sla.SEVERITIES],
                           webhook_channels=[c["name"] for c in db().channels() if c["kind"] != "email"],
                           zone_rows=zones.rows(values.get("zone_levels") or "", zones.known(db())))


@bp.route("/settings/policy-example")
@admin_required
def policy_example():
    """Commented example compliance policy (copy of PyFRC2G examples/policy.example.yml)."""
    import os

    from flask import Response

    candidates = [os.path.join(os.path.dirname(os.path.abspath(__file__)), "static", "policy.example.yml")]
    path = next((p for p in candidates if os.path.isfile(p)), None)
    if path is None:
        abort(404)
    with open(path, encoding="utf-8") as f:
        return Response(f.read(), mimetype="text/plain")


# ---------------------------------------------------------------------------
# CISO Assistant
# ---------------------------------------------------------------------------

_ID = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
CISO_FIELDS = ("ciso_url", "ciso_folder_id", "ciso_evidence_id", "ciso_changes_evidence_id", "ciso_observation")


def _ciso_form(current):
    """Validate the CISO Assistant form. Returns (values, errors)."""
    form, errors = request.form, []
    values = {key: form.get(key, "").strip() for key in CISO_FIELDS}
    values["ciso_url"] = values["ciso_url"].rstrip("/")
    values["ciso_enabled"] = form.get("ciso_enabled") == "1"
    values["ciso_auto"] = form.get("ciso_auto") == "1"
    values["ciso_verify_ssl"] = form.get("ciso_verify_ssl") == "1"
    values["ciso_changes"] = form.get("ciso_changes") == "1"
    values["ciso_site_folders"] = {}
    for line in form.get("ciso_site_folders", "").splitlines():
        if not line.strip():
            continue
        site, sep, folder = (part.strip() for part in line.partition("="))
        if not sep or not site or len(site) > 64 or not _ID.match(folder):
            errors.append(f"Folder per site: '{line.strip()}' is not 'site=folder id'.")
        else:
            values["ciso_site_folders"][site] = folder
    values["ciso_token"] = form.get("ciso_token", "").strip() or current.get("ciso_token", "")
    pem = form.get("ciso_ca_pem", "").strip()
    values["ciso_ca_pem"] = pem or ("" if form.get("ciso_ca_clear") else current.get("ciso_ca_pem", ""))
    if values["ciso_url"] and not re.match(r"^https?://[^\s/]+", values["ciso_url"]):
        errors.append("URL must start with https:// (or http://).")
    for key, label in (("ciso_folder_id", "Folder id"), ("ciso_evidence_id", "Default evidence id"),
                       ("ciso_changes_evidence_id", "Change report evidence id")):
        if values[key] and not _ID.match(values[key]):
            errors.append(f"{label}: letters, digits, '-', '_', '.' or ':' only.")
    if values["ciso_ca_pem"] and "BEGIN CERTIFICATE" not in values["ciso_ca_pem"]:
        errors.append("CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----).")
    if values["ciso_enabled"] and not (values["ciso_url"] and values["ciso_token"] and values["ciso_folder_id"]):
        errors.append("To enable CISO Assistant, fill in the URL, the API token and the folder id.")
    return values, errors


def _ciso_view(values):
    """Values shown by the CISO Assistant form (secrets replaced by flags)."""
    view = {key: values.get(key, "") for key in CISO_FIELDS}
    view.update(site_folders="\n".join(f"{site}={folder}" for site, folder in
                                       (values.get("ciso_site_folders") or {}).items()),
                changes=values.get("ciso_changes"), enabled=values.get("ciso_enabled"), auto=values.get("ciso_auto"),
                verify_ssl=values.get("ciso_verify_ssl", True), has_token=bool(values.get("ciso_token")),
                has_ca=bool(values.get("ciso_ca_pem")))
    return view


@bp.route("/targets", methods=["GET", "POST"])
@admin_required
def targets():
    """Score targets by site or environment: the score a firewall must stay under."""
    from pyfrc2g_web.services import score_targets as goals

    rules = db().settings().get("score_targets") or []
    if request.method == "POST":
        try:
            rules = goals.parse(request.form.getlist("kind"), request.form.getlist("name"),
                                request.form.getlist("target"), request.form.getlist("by"))
        except goals.TargetError as e:
            flash(str(e), "error")
        else:
            db().save_settings({"score_targets": rules})
            db().add_event(g.user["username"], "score targets changed", f"{len(rules)} target(s)")
            flash("Targets saved.", "ok")
            return redirect(url_for("admin.targets"))
    gateways = firewall_access.labelled_gateways(db())
    return render_template("admin/targets.html", rules=rules, kinds=goals.KINDS,
                           sites=sorted({gw["site"] for gw in gateways if gw["site"]}),
                           environments=sorted({gw["environment"] for gw in gateways if gw["environment"]}),
                           status=goals.evaluate(gateways, rules, lambda gw: db().score_history(gw["id"], 60)))


@bp.route("/ciso", methods=["GET", "POST"])
@admin_required
def ciso():
    """CISO Assistant integration settings, with an optional connection test."""
    from pyfrc2g_web.services import ciso as ciso_client

    current = db().settings()
    if request.method == "POST":
        values, errors = _ciso_form(current)
        if errors:
            for error in errors:
                flash(error, "error")
            return render_template("admin/ciso.html", c=_ciso_view(dict(current, **values)),
                                   uploads=db().ciso_uploads(limit=30), default_note=ciso_client.DEFAULT_OBSERVATION)
        db().save_settings(values)
        db().add_event(g.user["username"], "CISO Assistant settings updated",
                       "enabled" if values["ciso_enabled"] else "disabled")
        flash("CISO Assistant settings saved (token encrypted).", "ok")
        if request.form.get("test") == "1":
            ok, message = ciso_client.test_connection(db().settings(), os.path.join(current_app.data_dir, "tmp"))
            flash(message, "ok" if ok else "error")
        return redirect(url_for("admin.ciso"))
    return render_template("admin/ciso.html", c=_ciso_view(current), uploads=db().ciso_uploads(limit=30),
                           default_note=ciso_client.DEFAULT_OBSERVATION)


# ---------------------------------------------------------------------------
# Users and events
# ---------------------------------------------------------------------------

@bp.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    """List local and SSO users (GET) or create a local user (POST)."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        role = request.form.get("role", "viewer")
        password = request.form.get("password", "")
        problem = security.password_problem(password)
        if not _NAME.match(username):
            flash("User name: letters, digits, '.', '_' or '-'.", "error")
        elif role not in security.ROLES:
            flash("Unknown role.", "error")
        elif problem:
            flash(problem, "error")
        elif db().user(username=username):
            flash(f"User {username} already exists.", "error")
        else:
            try:
                scope = firewall_access.parse_scope_text(request.form.get("scope", "")) if role != "admin" else None
            except firewall_access.ScopeError as e:
                flash(str(e), "error")
                return redirect(url_for("admin.users"))
            user_id = db().create_user(username, security.hash_password(password), role, must_change=True)
            db().update_user(user_id, scope=scope)
            db().add_event(g.user["username"], "user created",
                           f"{username} ({role}; {firewall_access.describe(scope)})")
            flash(f"User {username} created.", "ok")
        return redirect(url_for("admin.users"))
    users_list = db().users()
    failed = db().failed_signins()
    for u in users_list:
        u["scope_view"] = ""
        if u["role"] != "admin":
            u["scope_view"] = firewall_access.scope_text(firewall_access.parse_scope(u["scope"]))
        u["restricted"] = u["role"] != "admin" and bool(u["scope"])
        u["sessions"] = len(db().sessions(u["id"]))
        u["failed"] = failed.get(u["username"].lower(), 0)
        u["idle"] = account_review.idle_days(u)
    days = current_app.config.get("INACTIVE_DAYS", 0)
    idle = {u["id"]: n for u, n in account_review.inactive(users_list, days)}
    disablable = sum(1 for u in users_list if u["id"] in idle
                     and account_review.can_disable(u, users_list, g.user["id"]) is None)
    return render_template("admin/users.html", users=users_list, idle=idle, inactive_days=days, disablable=disablable,
                           roles=security.ROLES, role_help=security.ROLE_HELP,
                           group_scopes=firewall_access.group_scopes_text(db().settings().get("group_scopes")))


@bp.route("/users/disable-inactive", methods=["POST"])
@admin_required
def disable_inactive():
    """Account review: disable every enabled account idle for INACTIVE_DAYS days or more (never your own)."""
    days = current_app.config.get("INACTIVE_DAYS", 0)
    count = 0
    for user, _ in account_review.inactive(db().users(), days):
        if account_review.can_disable(user, db().users(), g.user["id"]) is None:
            db().set_user_disabled(user["id"], True)
            db().add_event(g.user["username"], "user disabled", f"{user['username']} (inactive)")
            count += 1
    flash(f"{count} inactive account(s) disabled." if count else "No inactive account to disable.", "ok")
    return redirect(url_for("admin.users"))


@bp.route("/users/group-scopes", methods=["POST"])
@admin_required
def group_scopes():
    """Mapping identity-provider groups -> firewalls (sites, tags, names) for the SSO users."""
    try:
        rules = firewall_access.parse_group_scopes(request.form.get("group_scopes", ""))
    except firewall_access.ScopeError as e:
        flash(str(e), "error")
    else:
        db().save_settings({"group_scopes": rules})
        db().add_event(g.user["username"], "group scopes saved", f"{len(rules)} rule(s)")
        flash(f"{len(rules)} group scope rule(s) saved: they apply at the next sign-in of each SSO user.", "ok")
    return redirect(url_for("admin.users"))


@bp.route("/users/<int:user_id>", methods=["POST"])
@admin_required
def update_user(user_id):
    """Delete a user or change their role, scope or password (action field)."""
    user = db().user(user_id=user_id)
    if user is None:
        abort(404)
    action = request.form.get("action")
    if action == "delete":
        if user_id == g.user["id"]:
            flash("You cannot delete your own account.", "error")
        elif user["role"] == "admin" and db().count_users("admin") <= 1:
            flash("The last administrator cannot be deleted.", "error")
        else:
            db().delete_user(user_id)
            db().add_event(g.user["username"], "user deleted", user["username"])
            flash(f"User {user['username']} deleted.", "ok")
    elif action == "role":
        role = request.form.get("role")
        if role not in security.ROLES:
            abort(400)
        if user["role"] == "admin" and role != "admin" and db().count_users("admin") <= 1:
            flash("At least one administrator is required.", "error")
        else:
            db().update_user(user_id, role=role)
            db().add_event(g.user["username"], "role changed", f"{user['username']}: {user['role']} -> {role}")
            flash(f"{user['username']} is now {role}.", "ok")
    elif action == "scope":
        try:
            scope = firewall_access.parse_scope_text(request.form.get("scope", ""))
        except firewall_access.ScopeError as e:
            flash(str(e), "error")
        else:
            db().update_user(user_id, scope=scope)
            db().add_event(g.user["username"], "scope changed",
                           f"{user['username']}: {firewall_access.describe(scope)}")
            flash(f"Scope of {user['username']}: {firewall_access.describe(scope)}.", "ok")
    elif action in ("disable", "enable"):
        reason = account_review.can_disable(user, db().users(), g.user["id"]) if action == "disable" else None
        if reason:
            flash(reason, "error")
        else:
            db().set_user_disabled(user_id, action == "disable")
            db().add_event(g.user["username"], f"user {action}d", user["username"])
            flash(f"{user['username']} {action}d" + (": sessions and API tokens revoked." if action == "disable"
                                                     else "."), "ok")
    elif action == "unlock":
        addresses = current_app.guard.unlock(user["username"])
        db().add_event(g.user["username"], "sign-in unlocked", f"{user['username']} ({addresses} address(es))")
        flash(f"Sign-in locks of {user['username']} cleared.", "ok")
    elif action == "mfa_reset":
        db().disable_totp(user_id)
        db().delete_user_api_tokens(user_id)  # Whoever lost the device may have lost more: tokens are renewed.
        db().add_event(g.user["username"], "mfa reset", user["username"])
        flash(f"Two-factor authentication of {user['username']} turned off: they can enrol again.", "ok")
    elif action == "password":
        password = request.form.get("password", "")
        problem = security.password_problem(password)
        if user["password_hash"] == "!oidc":
            flash(f"{user['username']} signs in through the identity provider: no local password.", "error")
        elif problem:
            flash(problem, "error")
        else:
            db().update_user(user_id, password_hash=security.hash_password(password), must_change=True)
            db().delete_user_api_tokens(user_id)
            db().add_event(g.user["username"], "password reset", user["username"])
            flash(f"Password of {user['username']} changed: their sessions are signed out and they must choose "
                  "another password at the next sign-in.", "ok")
    return redirect(url_for("admin.users"))


def audit_required(view):
    """Like permission_required("audit"), and not for a user limited to some firewalls: the log is global."""
    guarded = permission_required("audit")

    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if firewall_access.is_restricted():
            abort(403)
        return view(*args, **kwargs)
    return guarded(wrapped)


@bp.route("/events")
@audit_required
def events():
    """Show the event log."""
    return render_template("admin/events.html", events=db().events(), export=current_app.db.on_event is not None,
                           **_signed_context(), verdict=None, chain=None)


def _signed_context():
    from pyfrc2g_web.services import audit_log_export

    start, end = audit_log_export.default_period()
    return {"fingerprint": audit_log_export.fingerprint(audit_log_export.public_pem(db())), "start": start, "end": end,
            "keys": audit_log_export.keys(db()), "active_key": audit_log_export.active(db())["id"],
            "tsa": bool((db().settings().get("tsa_url") or "").strip()),
            "mfa_on": bool(db().mfa(g.user["id"])["enabled"])}


@bp.route("/events/signed.zip")
@audit_required
def events_signed():
    """The event log of a period as a signed archive (see audit_log_export.py)."""
    from flask import Response

    from pyfrc2g_web.services import audit_log_export

    try:
        content, manifest = audit_log_export.build(db(), request.args.get("from", ""), request.args.get("to", ""),
                                              g.user["username"])
    except audit_log_export.ExportError as e:
        flash(str(e), "error")
        return redirect(url_for("admin.events"))
    period = manifest["period"]
    db().add_event(g.user["username"], "signed audit export",
                   f"{period['from']} to {period['to']}: {manifest['events']} event(s)")
    response = Response(content, mimetype="application/zip")
    response.headers["Content-Disposition"] = (
        f'attachment; filename="pyfrc2g-audit-{period["from"]}_{period["to"]}.zip"')
    return response


@bp.route("/events/public-key.pem")
@audit_required
def events_public_key():
    from flask import Response

    from pyfrc2g_web.services import audit_log_export

    key_id = request.args.get("key") or None
    try:
        pem = audit_log_export.public_pem(db(), key_id)
    except audit_log_export.ExportError:
        abort(404)
    response = Response(pem, mimetype="application/x-pem-file")
    name = key_id or "active"
    response.headers["Content-Disposition"] = f'attachment; filename="pyfrc2g-audit-public-key-{name}.pem"'
    return response


@bp.route("/events/verify", methods=["POST"])
@audit_required
def events_verify():
    """Check a signed archive: the signature of the manifest and the hash of each file."""
    from pyfrc2g_web.services import audit_log_export

    upload = request.files.get("archive")
    if not upload or not upload.filename:
        flash("Choose the archive to check.", "error")
        return redirect(url_for("admin.events"))
    content = upload.read(audit_log_export.MAX_ARCHIVE + 1)
    if len(content) > audit_log_export.MAX_ARCHIVE:
        flash("The archive is too large.", "error")
        return redirect(url_for("admin.events"))
    result = audit_log_export.verify(db(), content)
    db().add_event(g.user["username"], "signed audit export checked", "valid" if result["ok"] else "INVALID")
    return render_template("admin/events.html", events=db().events(), export=current_app.db.on_event is not None,
                           **_signed_context(), verdict=result, chain=None)


@bp.route("/events/chain", methods=["POST"])
@audit_required
def events_chain():
    """Walk the whole hash chain of the event log and say where it breaks, if it does."""
    from pyfrc2g_web.services import event_integrity

    result = event_integrity.verify(db())
    db().add_event(g.user["username"], "event chain checked",
                   "intact" if result["ok"] else f"BROKEN at event {result['break']['id']}")
    return render_template("admin/events.html", events=db().events(), export=current_app.db.on_event is not None,
                           **_signed_context(), verdict=None, chain=result)


@bp.route("/events/rotate-key", methods=["POST"])
@admin_required
def events_rotate_key():
    """Retire the signing key and create the next one (the old public key stays in the registry)."""
    from pyfrc2g_web.services import audit_log_export

    if not _reauthenticated():
        flash("Re-authentication failed: password or code is wrong." if not _is_sso()
              else "Sign out and sign in again, then rotate the key within 15 minutes.", "error")
    else:
        new = audit_log_export.rotate(db(), g.user["username"])
        flash(f"New signing key {new['id']} ({new['fingerprint'][:19]}…). Archives made with the older keys still "
              "check.", "ok")
    return redirect(url_for("admin.events"))


@bp.route("/events.<fmt>")
@audit_required
def events_export(fmt):
    """Download of the event log (JSON lines or CSV), for archiving or a SIEM that pulls files."""
    import csv
    import io
    import json

    from flask import Response

    if fmt not in ("json", "csv"):
        abort(404)
    rows = db().events(limit=min(request.args.get("limit", 5000, type=int), 50000))
    fields = ("time", "username", "action", "detail")
    if fmt == "json":
        body, mime = "\n".join(json.dumps({k: r[k] for k in fields}, ensure_ascii=False) for r in rows), \
            "application/x-ndjson"
    else:
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(fields)
        for r in rows:
            writer.writerow([csv_sanitizer.cell(r[k]) for k in fields])  # Spreadsheet formulas are neutralised.
        body, mime = out.getvalue(), "text/csv"
    db().add_event(g.user["username"], "event log exported", fmt)
    response = Response(body, mimetype=mime)
    extension = "csv" if fmt == "csv" else "jsonl"
    response.headers["Content-Disposition"] = f'attachment; filename="pyfrc2g-events.{extension}"'
    return response


# ---------------------------------------------------------------------------
# Active sessions
# ---------------------------------------------------------------------------

@bp.route("/sessions", methods=["GET", "POST"])
@admin_required
def sessions():
    """List active sessions and revoke one (opaque ref) or all of a user (user_id)."""
    if request.method == "POST":
        ref, user_id = request.form.get("ref"), request.form.get("user_id", type=int)
        if ref:
            target = next((s for s in db().sessions() if s["ref"] == ref), None)
            token = db().token_of_ref(ref) if target else None
            if token and token != g.session_token and db().delete_sessions(token=token):
                db().add_event(g.user["username"], "session revoked", f"{target['username']} from {target['address']}")
                flash(f"Session of {target['username']} revoked.", "ok")
        elif user_id is not None:
            user = db().user(user_id=user_id)
            count = db().delete_sessions(user_id=user_id, except_token=g.session_token)
            if user:
                db().add_event(g.user["username"], "sessions revoked", f"{user['username']}: {count}")
                flash(f"{count} session(s) of {user['username']} revoked.", "ok")
        return redirect(url_for("admin.sessions"))
    return render_template("admin/sessions.html", sessions=db().sessions(),
                           current=db().session_ref(g.session_token),
                           limit=current_app.config.get("MAX_SESSIONS", 0))


# ---------------------------------------------------------------------------
# Notifications and scheduled reports
# ---------------------------------------------------------------------------

_LABEL = re.compile(r"^\w[\w .:-]{0,59}$", re.UNICODE)


def _add_channel(notifier, form):
    """Validate the form and create a notification channel. Raises NotifyError."""
    from pyfrc2g_web.services import notify

    cfg = notifier.cfg
    name, kind = form.get("name", "").strip(), form.get("kind", "")
    if not _LABEL.match(name):
        raise notify.NotifyError("Name: 1 to 60 letters, digits, spaces, '.', ':' or '-'.")
    if kind not in dict(notify.KINDS):
        raise notify.NotifyError("Unknown kind of channel.")
    events = [e for e in form.getlist("events") if e in dict(notify.EVENTS)]
    if not events:
        raise notify.NotifyError("Choose at least one event.")
    if kind == "email":
        if cfg["smtp"] is None:
            raise notify.NotifyError("No mail server configured (PYFRC2G_SMTP_HOST).")
        target = json.dumps(notify.parse_recipients(form.get("target"), cfg))
    else:
        target = notify.check_url(kind, form.get("target"), cfg)
    secret = form.get("secret", "")[:200] if kind == "webhook" else ""
    try:
        scope = firewall_access.parse_scope_text(form.get("scope"))
    except firewall_access.ScopeError as e:
        raise notify.NotifyError(str(e)) from e
    detail = "full" if form.get("detail") == "full" else "minimal"
    try:
        return db().add_channel(name, kind, target, secret, events, detail, scope, g.user["username"]), name, kind
    except IntegrityError as e:
        raise notify.NotifyError("A channel has this name.") from e


DIGEST_NAME = "Weekly digest"


def _add_schedule(notifier, form):
    """Validate the form and create a scheduled e-mail report. Raises NotifyError."""
    from pyfrc2g_web.services import notify

    name = form.get("name", "").strip()
    if not _LABEL.match(name):
        raise notify.NotifyError("Name: 1 to 60 letters, digits, spaces, '.', ':' or '-'.")
    if notifier.cfg["smtp"] is None:
        raise notify.NotifyError("No mail server configured (PYFRC2G_SMTP_HOST).")
    fmt = form.get("format", "")
    if fmt not in ("pdf", "xlsx", "digest", "executive", "compliance", "xlsx-management", "xlsx-auditor",
                   "pdf-auditor"):
        raise notify.NotifyError("Choose a format.")
    cron = notify.check_cron(form.get("cron"))
    site, tag = notify.clean(form.get("site"), 64), notify.clean(form.get("tag"), 64)
    recipients = notify.parse_recipients(form.get("recipients"), notifier.cfg)
    try:
        return db().add_schedule(name, fmt, cron, recipients, site, tag, g.user["username"]), name
    except IntegrityError as e:
        raise notify.NotifyError("A schedule has this name.") from e


@bp.route("/notifications", methods=["GET", "POST"])
@admin_required
def notifications():
    """Notification channels, drift threshold and scheduled reports (action field selects the operation)."""
    from pyfrc2g_web.services import notify

    notifier = db().notifier
    user = g.user["username"]
    if request.method == "POST":
        form, action = request.form, request.form.get("action", "")
        channel_id, schedule_id = form.get("channel_id", type=int), form.get("schedule_id", type=int)
        channel = db().channel(channel_id) if channel_id else None
        schedule = db().schedule(schedule_id) if schedule_id else None
        try:
            if action == "add_channel":
                _, name, kind = _add_channel(notifier, form)
                db().add_event(user, "notification channel added", f"{name} ({kind})")
                flash(f"Channel {name} added. Use Test to check it.", "ok")
            elif action == "thresholds":
                drift = form.get("notify_drift", type=int, default=10)
                stale = form.get("notify_stale_hours", type=int, default=48)
                if not 0 <= drift <= 100:
                    raise notify.NotifyError("Risk rise: between 0 (never) and 100 points.")
                if not 0 <= stale <= 8760:
                    raise notify.NotifyError("Analysis too old: between 0 (never) and 8760 hours.")
                db().save_settings({"notify_drift": drift, "notify_stale_hours": stale})
                db().add_event(user, "notification thresholds changed", f"rise {drift} points, stale {stale} h")
                flash("Thresholds saved.", "ok")
            elif action == "add_digest":
                if any(s["name"] == DIGEST_NAME for s in db().schedules()):
                    raise notify.NotifyError("The weekly digest is already set up: change or delete it below.")
                day, hour = form.get("day", type=int, default=1), form.get("hour", type=int, default=7)
                if not (0 <= day <= 6 and 0 <= hour <= 23):
                    raise notify.NotifyError("Choose a day and an hour.")
                _add_schedule(notifier, {"name": DIGEST_NAME, "format": "digest", "cron": f"0 {hour} * * {day}",
                                         "recipients": form.get("recipients", ""), "site": "", "tag": ""})
                db().add_event(user, "report schedule added", DIGEST_NAME)
                flash("Weekly digest set up.", "ok")
            elif action == "add_schedule":
                _, name = _add_schedule(notifier, form)
                db().add_event(user, "report schedule added", name)
                flash(f"Schedule {name} added.", "ok")
            elif channel and action in ("channel_toggle", "channel_delete", "channel_test"):
                if action == "channel_delete":
                    db().delete_channel(channel["id"])
                elif action == "channel_toggle":
                    db().set_channel_enabled(channel["id"], not channel["enabled"])
                else:
                    notify.test_message(notifier, channel)
                    flash("Test queued: the result is in the event log.", "ok")
                db().add_event(user, f"notification channel {action.split('_')[1]}", channel["name"])
            elif schedule and action in ("schedule_toggle", "schedule_delete", "schedule_send"):
                if action == "schedule_delete":
                    db().delete_schedule(schedule["id"])
                elif action == "schedule_toggle":
                    db().set_schedule_enabled(schedule["id"], not schedule["enabled"])
                elif notify.send_report(db(), notifier, schedule, "manual"):
                    flash("Report queued: the result is in the event log.", "ok")
                else:
                    flash("The report could not be built (see the event log).", "error")
                db().add_event(user, f"report schedule {action.split('_')[1]}", schedule["name"])
            else:
                abort(400)
        except notify.NotifyError as e:
            flash(str(e), "error")
        return redirect(url_for("admin.notifications"))
    channels = db().channels()
    for channel in channels:
        channel["shown"] = notify.describe_target(channel)
    schedules = db().schedules()
    for schedule in schedules:
        schedule["next"] = notify.describe_schedule(schedule)
    return render_template("admin/notifications.html", channels=channels, schedules=schedules, cfg=notifier.cfg,
                           digest=next((s for s in schedules if s["name"] == DIGEST_NAME), None),
                           kinds=notify.KINDS, events=notify.EVENTS,
                           event_labels=dict(notify.EVENTS), cron_examples=notify.CRON_EXAMPLES,
                           drift=db().settings().get("notify_drift"), stale=db().settings().get("notify_stale_hours"))


# ---------------------------------------------------------------------------
# API tokens
# ---------------------------------------------------------------------------

@bp.route("/tokens", methods=["GET", "POST"])
@admin_required
def tokens():
    """List the API tokens of every user and revoke them."""
    if request.method == "POST":
        token_id = request.form.get("token_id", type=int)
        found = next((t for t in db().api_tokens() if t["id"] == token_id), None)
        if found and db().delete_api_token(token_id):
            db().add_event(g.user["username"], "api token revoked", f"{found['name']} of {found['username']}")
            flash(f"Token {found['name']} of {found['username']} revoked.", "ok")
        return redirect(url_for("admin.tokens"))
    return render_template("admin/tokens.html", tokens=db().api_tokens())


# ---------------------------------------------------------------------------
# Backup and key rotation
# ---------------------------------------------------------------------------

@bp.route("/backup", methods=["GET", "POST"])
@admin_required
def backup():
    """Download an encrypted backup or re-encrypt stored values with the current key."""
    from pyfrc2g_web.services import backup as backups

    action = request.form.get("action") if request.method == "POST" else None
    if action == "download":
        passphrase = request.form.get("passphrase", "")
        if not _reauthenticated():
            flash("Re-authentication failed: password or code is wrong." if not _is_sso()
                  else "Sign out and sign in again, then download the backup within 15 minutes.", "error")
        elif passphrase != request.form.get("confirm", ""):
            flash("The passphrases do not match.", "error")
        else:
            try:
                path = backups.make_backup(db(), os.path.join(current_app.data_dir, "tmp"), passphrase)
            except backups.BackupError as e:
                flash(str(e), "error")
            else:
                return _send_and_delete(path)
    elif action == "rotate":
        status = backups.rotation_status(db())
        if not status["old"]:
            flash("Nothing to re-encrypt: every value already uses the current key.", "ok")
        else:
            count = backups.rotate(db())
            db().add_event(g.user["username"], "key rotation", f"{count} value(s) re-encrypted")
            flash(f"{count} value(s) re-encrypted with the current key. You can now remove "
                  "PYFRC2G_SECRET_KEY_OLD and restart.", "ok")
        return redirect(url_for("admin.backup"))
    return render_template("admin/backup.html", status=backups.rotation_status(db()), sso=_is_sso(),
                           mfa=db().mfa(g.user["id"])["enabled"],
                           old_key=bool(os.environ.get("PYFRC2G_SECRET_KEY_OLD", "").strip()),
                           min_length=backups.MIN_PASSPHRASE)


def _is_sso():
    from pyfrc2g_web.oidc import is_sso_user

    return is_sso_user(g.user)


def _reauthenticated():
    """Step-up before a sensitive download: the password (and the TOTP code when the second factor is on).

    An SSO account has no local password: its sign-in must be recent (15 minutes) instead.
    """
    from datetime import datetime

    if _is_sso():
        created = db().session_created(g.session_token)
        try:
            return time.time() - datetime.strptime(created, "%Y-%m-%d %H:%M:%S").timestamp() < 900
        except (TypeError, ValueError):
            return False
    keys = (f"stepup:{g.user['id']}",)
    if current_app.throttle.blocked(*keys):
        return False
    ok = security.check_password(g.user, request.form.get("current", ""))
    if ok and db().mfa(g.user["id"])["enabled"]:
        from pyfrc2g_web.routes import _second_factor_ok

        ok = _second_factor_ok(request.form.get("code", ""))
    if ok:
        current_app.throttle.reset(*keys)
    else:
        current_app.throttle.fail(*keys)
    return ok


def _send_and_delete(path):
    """Stream the file to the client, then delete it."""
    from datetime import datetime

    from flask import Response

    def stream():
        try:
            with open(path, "rb") as f:
                while chunk := f.read(1024 * 1024):
                    yield chunk
        finally:
            os.unlink(path)

    db().add_event(g.user["username"], "backup downloaded", f"{os.path.getsize(path)} bytes")
    db().set_meta("onboarding:backup", "1")
    response = Response(stream(), mimetype="application/octet-stream")
    response.headers["Content-Disposition"] = f'attachment; filename="pyfrc2g-{datetime.now():%Y%m%d-%H%M}.bak"'
    response.headers["Content-Length"] = str(os.path.getsize(path))
    return response


# ---------------------------------------------------------------------------
# Compliance policies per site / tag
# ---------------------------------------------------------------------------

_SCOPE_NAME = re.compile(r"^[\w .:-]{1,64}$", re.UNICODE)


def _scope_choices():
    """Sites and tags already used by the firewalls (suggestions)."""
    from pyfrc2g_web.services import ciso

    sites, tags = set(), set()
    for gw in db().gateways():
        opts = ciso.options_of(db(), gw)
        if opts["site"]:
            sites.add(opts["site"])
        tags.update(opts["tags"])
    return sorted(sites), sorted(tags)


@bp.route("/policies", methods=["GET", "POST"])
@admin_required
def policies():
    """Manage compliance policies scoped to a site or a tag."""
    from pyfrc2g.analysis.policy import PolicyError, parse_policy

    items = list(db().settings().get("scoped_policies") or [])
    if request.method == "POST":
        form = request.form
        index = form.get("index", type=int)
        if form.get("action") == "delete":
            if index is not None and 0 <= index < len(items):
                removed = items.pop(index)
                db().save_settings({"scoped_policies": items})
                db().add_event(g.user["username"], "scoped policy deleted", f"{removed['kind']} {removed['name']}")
                flash("Policy deleted.", "ok")
            return redirect(url_for("admin.policies"))
        kind, name, text = form.get("kind", ""), form.get("name", "").strip(), form.get("policy", "")
        error = None
        if kind not in ("site", "tag"):
            error = "Choose site or tag."
        elif not _SCOPE_NAME.match(name):
            error = "Name: letters, digits, spaces, '.', ':', '_' or '-' (64 characters max)."
        elif not text.strip():
            error = "Paste a policy."
        else:
            try:
                count = len(parse_policy(text))
            except PolicyError as e:
                error = f"Policy: {e}"
        if error:
            flash(error, "error")
        else:
            entry = {"kind": kind, "name": name, "policy": text}
            if index is not None and 0 <= index < len(items):
                items[index] = entry
            else:
                items.append(entry)
            db().save_settings({"scoped_policies": items})
            db().add_event(g.user["username"], "scoped policy saved", f"{kind} {name}")
            flash(f"Policy for {kind} {name} saved: {count} rule(s).", "ok")
            return redirect(url_for("admin.policies"))
    sites, tags = _scope_choices()
    return render_template("admin/policies.html", items=items, sites=sites, tags=tags)


@bp.route("/policy-library", methods=["GET", "POST"])
@admin_required
def policy_library():
    """Ready-made compliance policies: tick some, choose where they go (global, a site or a tag), adapt them after."""
    from pyfrc2g_web.services import policy_library

    settings = db().settings()
    scoped = list(settings.get("scoped_policies") or [])
    packs = policy_library.packs()
    catalogue = {p["id"]: p for pack in packs for p in pack["policies"]}
    target = request.values.get("target", "global")
    if request.method == "POST":
        chosen = [catalogue[i] for i in request.form.getlist("policy") if i in catalogue]
        kind, _, name = target.partition(":")
        if not chosen:
            flash("Tick at least one policy.", "error")
        elif target != "global" and not (kind in ("site", "tag") and _SCOPE_NAME.match(name)):
            flash("Choose where to add them: the global policy, a site or a tag.", "error")
        else:
            try:
                if target == "global":
                    db().save_settings({"policy": policy_library.merge(settings.get("policy") or "", chosen)})
                else:
                    index = next((i for i, s in enumerate(scoped) if s["kind"] == kind and s["name"] == name), None)
                    text = policy_library.merge(scoped[index]["policy"] if index is not None else "", chosen)
                    if index is None:
                        scoped.append({"kind": kind, "name": name, "policy": text})
                    else:
                        scoped[index] = dict(scoped[index], policy=text)
                    db().save_settings({"scoped_policies": scoped})
            except ValueError as e:
                flash(f"Policy: {e}", "error")
            else:
                where = "the global policy" if target == "global" else f"the policy of {kind} {name}"
                db().add_event(g.user["username"], "policies added", f"{len(chosen)} from the library to {where}")
                flash(f"{len(chosen)} policy(ies) added to {where}: they apply from the next analysis. "
                      "Adapt the interface names if yours differ.", "ok")
                return redirect(url_for("admin.policy_library", target=target))
    kind, _, name = target.partition(":")
    text = settings.get("policy") or "" if target == "global" else next(
        (s["policy"] for s in scoped if s["kind"] == kind and s["name"] == name), "")
    sites, tags = _scope_choices()
    return render_template("admin/policy_library.html", packs=packs, target=target,
                           present=policy_library.present(text), sites=sites, tags=tags)


# ---------------------------------------------------------------------------
# Accepted risks
# ---------------------------------------------------------------------------

def _exceptions_page(pattern_form=None, preview=None):
    """The accepted risks page; `pattern_form` / `preview` re-show the suppression pattern being written."""
    from datetime import date

    from pyfrc2g_web.services import accepted_risks as accepted

    items = db().exceptions()
    days = current_app.config.get("RISK_REMINDER_DAYS", 14)
    soon = {e["id"]: left for e, left in accepted.expiring(items, days)}
    unused = accepted.unused(db(), items)
    for e in items:
        e["renewable"] = accepted.renewable(e, items)
    return render_template("admin/exceptions.html", items=items, today=date.today().isoformat(), soon=soon,
                           days=days, four_eyes=current_app.config.get("RISK_FOUR_EYES"), unused=unused,
                           pattern_form=pattern_form or {}, preview=preview,
                           firewall_names=sorted(gw["name"] for gw in db().gateways()),
                           describe=accepted.describe)


@bp.route("/exceptions")
@audit_required
def exceptions():
    """List accepted risks with their approval status and upcoming expirations."""
    return _exceptions_page()


@bp.route("/exceptions/pattern", methods=["POST"])
@permission_required("propose_risk")
def exception_pattern():
    """
    Write a suppression pattern (accept every finding that matches some conditions): preview what it would accept,
    then save it. CRITICAL findings are never accepted by a pattern. Same approval rules as any accepted risk.
    """
    import re
    from datetime import date

    from pyfrc2g.analysis.exceptions import ExceptionsError, validate_pattern

    from pyfrc2g_web.services import accepted_risks as accepted

    if firewall_access.is_restricted():
        abort(403)  # A pattern may reach firewalls outside a scope.
    form = {k: request.form.get(k, "").strip() for k in ("check", "interface", "contains", "severity", "firewall",
                                                           "reason", "owner", "expires")}
    try:
        pattern = validate_pattern({k: form[k] for k in ("check", "interface", "contains", "severity")})
    except ExceptionsError as e:
        flash(f"Suppression pattern: {e}.", "error")
        return _exceptions_page(form)
    gateway = form["firewall"] if form["firewall"] in {gw["name"] for gw in db().gateways()} else None
    found = accepted.preview_pattern(db(), pattern, gateway)
    if request.form.get("action") != "save":
        return _exceptions_page(form, {"pattern": pattern, **found})
    if not form["reason"] or len(form["reason"]) > 500:
        flash("Give the justification (500 characters max).", "error")
    elif form["expires"] and (not re.match(r"^\d{4}-\d{2}-\d{2}$", form["expires"])
                              or form["expires"] <= date.today().isoformat()):
        flash("Expiry: a future date (YYYY-MM-DD), or empty.", "error")
    elif not found["total"]:
        flash("This pattern matches no finding at the moment: nothing to accept.", "error")
    else:
        approve_now = security.can("approve_risk") and not current_app.config.get("RISK_FOUR_EYES")
        db().add_exception(gateway, "PATTERN", "", form["reason"], form["owner"][:64], form["expires"],
                           g.user["username"], approver=g.user["username"] if approve_now else None,
                           pattern=pattern)
        db().add_event(g.user["username"], "suppression rule accepted" if approve_now else "suppression rule proposed",
                       f"{accepted.describe(pattern)} on {gateway or 'all firewalls'}")
        if approve_now:
            names = None if not gateway else {gateway}
            accepted.refresh(db(), names)
            run_id = accepted.regenerate(current_app, db(), names, g.user["id"])
            flash(f"Suppression rule saved: {found['total']} finding(s) accepted."
                  + (" The reports are being regenerated." if run_id else ""), "ok")
            if run_id:
                return redirect(url_for("main.run", run_id=run_id))
        else:
            flash("Suppression rule proposed: it counts once an administrator approves it.", "ok")
    return redirect(url_for("admin.exceptions"))


@bp.route("/exceptions/history")
@audit_required
def exception_history():
    """Append-only trail of the proposals, decisions, renewals and removals of accepted risks."""
    return render_template("admin/exception_history.html", lines=db().exception_history())


@bp.route("/exceptions/prune", methods=["POST"])
@permission_required("approve_risk")
def prune_exceptions():
    """Remove the accepted risks that no longer cover any finding (they stay in the history)."""
    from pyfrc2g_web.services import accepted_risks as accepted

    items = db().exceptions()
    stale = accepted.unused(db(), items)
    for item in items:
        if item["id"] in stale:
            db().delete_exception(item["id"], g.user["username"], f"unused: {stale[item['id']]}")
    db().add_event(g.user["username"], "unused accepted risks removed", f"{len(stale)} exception(s)")
    flash(f"{len(stale)} unused accepted risk(s) removed." if stale else "No unused accepted risk.", "ok")
    return redirect(url_for("admin.exceptions"))


@bp.route("/exceptions/<int:exception_id>/renew", methods=["POST"])
@permission_required("propose_risk")
def renew_exception(exception_id):
    """
    Renew an accepted risk: a new acceptance (same check, rule and firewall) with a new expiry date, and the
    old one kept in the history. It follows the approval rules of a new acceptance.
    """
    from datetime import date

    from pyfrc2g_web.services import accepted_risks as accepted

    items = db().exceptions()
    item = next((e for e in items if e["id"] == exception_id), None)
    if item is None:
        abort(404)
    if firewall_access.is_restricted():
        abort(403)  # The page is global: a user limited to some firewalls does not decide for the others.
    expires = request.form.get("expires", "").strip()
    reason = request.form.get("reason", "").strip() or item["reason"]
    if not accepted.renewable(item, items):
        flash("This accepted risk is not approved yet, or is already renewed.", "error")
    elif not re.match(r"^\d{4}-\d{2}-\d{2}$", expires) or expires < date.today().isoformat():
        flash("Renewal: give a future expiry date (YYYY-MM-DD).", "error")
    elif len(reason) > 500:
        flash("Justification: 500 characters max.", "error")
    else:
        approve_now = security.can("approve_risk") and not current_app.config.get("RISK_FOUR_EYES")
        db().add_exception(item["gateway"], item["check_name"], item["rule_key"], reason, item["owner"], expires,
                           g.user["username"], approver=g.user["username"] if approve_now else None,
                           renews=item["id"], keys=item.get("keys"), pattern=item.get("pattern"))
        db().add_event(g.user["username"], "risk renewed" if approve_now else "risk renewal proposed",
                       f"{item['check_name']} on {item['gateway'] or 'all firewalls'} until {expires}")
        if not approve_now:
            flash("Renewal proposed: it counts once an administrator approves it.", "ok")
        else:
            names = None if not item["gateway"] else {item["gateway"]}
            accepted.refresh(db(), names)
            run_id = accepted.regenerate(current_app, db(), names, g.user["id"])
            flash(f"Accepted risk renewed until {expires}."
                  + (" The PDF, HTML and Excel reports are being regenerated." if run_id else ""), "ok")
            if run_id:
                return redirect(url_for("main.run", run_id=run_id))
    return redirect(url_for("admin.exceptions"))


@bp.route("/exceptions/<int:exception_id>/decide", methods=["POST"])
@permission_required("approve_risk")
def decide_exception(exception_id):
    """Approve or reject a proposed accepted risk. With four eyes the proposer cannot approve their own."""
    from pyfrc2g_web.services import accepted_risks as accepted

    item = next((e for e in db().exceptions() if e["id"] == exception_id), None)
    if item is None or item["status"] != "pending":
        abort(404)
    approve = request.form.get("decision") == "approve"
    if approve and item["username"] == g.user["username"] and current_app.config.get("RISK_FOUR_EYES"):
        flash("Four eyes: another administrator must approve a risk you proposed.", "error")
        return redirect(url_for("admin.exceptions"))
    db().decide_exception(exception_id, approve, g.user["username"])
    db().add_event(g.user["username"], "risk approved" if approve else "risk rejected",
                   f"{item['check_name']} on {item['gateway'] or 'all firewalls'} (proposed by {item['username']})")
    if not approve:
        flash("Proposal rejected.", "ok")
        return redirect(url_for("admin.exceptions"))
    names = None if not item["gateway"] else {item["gateway"]}
    accepted.refresh(db(), names)
    run_id = accepted.regenerate(current_app, db(), names, g.user["id"])
    flash("Risk approved: the finding no longer counts."
          + (" The PDF, HTML and Excel reports are being regenerated." if run_id else ""), "ok")
    return redirect(url_for("main.run", run_id=run_id) if run_id else url_for("admin.exceptions"))


@bp.route("/exceptions/<int:exception_id>/delete", methods=["POST"])
@permission_required("approve_risk")
def delete_exception(exception_id):
    """Remove an accepted risk so the finding counts again."""
    from pyfrc2g_web.services import accepted_risks as accepted

    item = next((e for e in db().exceptions() if e["id"] == exception_id), None)
    if item is None:
        abort(404)
    db().delete_exception(exception_id, g.user["username"])
    accepted.refresh(db(), None if not item["gateway"] else {item["gateway"]})
    db().add_event(g.user["username"], "accepted risk removed", f"{item['check_name']} {item['gateway'] or '(all)'}")
    run_id = accepted.regenerate(current_app, db(), None if not item["gateway"] else {item["gateway"]},
                                 g.user["id"])
    flash("Accepted risk removed: the finding counts again."
          + (" The PDF, HTML and Excel reports are being regenerated." if run_id else ""), "ok")
    return redirect(url_for("main.run", run_id=run_id) if run_id else url_for("admin.exceptions"))


# ---------------------------------------------------------------------------
# Teams and health
# ---------------------------------------------------------------------------

@bp.route("/teams", methods=["GET", "POST"])
@admin_required
def teams_page():
    """Groups of users: a finding can be assigned to a team and a mention of the team tells its members."""
    from pyfrc2g_web.services import teams as groups

    users_ = [u["username"] for u in db().users()]
    if request.method == "POST":
        action, name = request.form.get("action", ""), request.form.get("name", "").strip()
        if action == "delete" and name in db().teams():
            db().delete_team(name)
            db().add_event(g.user["username"], "team deleted", name)
            flash("Team deleted.", "ok")
        elif action == "save":
            try:
                existing = {t for t in db().teams() if t == name}
                name = name if existing else groups.check_name(name, users_)
                lower = {u.lower(): u for u in users_}
                members = sorted({lower[m.lower()] for m in re.split(r"[,;\s]+", request.form.get("members", ""))
                                  if m and m.lower() in lower})
                unknown = [m for m in re.split(r"[,;\s]+", request.form.get("members", ""))
                           if m and m.lower() not in lower]
                if unknown:
                    raise groups.TeamError("Not users: " + ", ".join(unknown[:5]))
                db().save_team(name, members)
                db().add_event(g.user["username"], "team saved", f"{name}: {len(members)} member(s)")
                flash(f"Team {name} saved.", "ok")
            except groups.TeamError as e:
                flash(str(e), "error")
        return redirect(url_for("admin.teams_page"))
    return render_template("admin/teams.html", teams=db().teams(), users=users_)


@bp.route("/health")
@admin_required
def health_page():
    from pyfrc2g_web.services import health

    return render_template("admin/health.html", **health.collect(db(), current_app))
