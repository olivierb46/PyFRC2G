"""
Main pages: sign-in, dashboard, firewall details (rules, audit, changes, NAT, matrix, usage,
graphs, reports, history), uploads, runs, trends, comparison, help, account.
"""

import logging
import time

from flask import (
    Blueprint,
    Response,
    abort,
    current_app,
    flash,
    g,
    redirect,
    render_template,
    request,
    url_for,
)

from pyfrc2g_web import api, security
from pyfrc2g_web.security import admin_required, login_required, permission_required
from pyfrc2g_web.services import firewall_access, preferences, remediation, sla, teams

bp = Blueprint("main", __name__)

MFA_WAIT = 300  # Seconds to type the second factor after the password.
TABS = (("overview", "Overview"), ("rules", "Rules"), ("audit", "Audit"), ("changes", "Changes"),
        ("nat", "NAT"), ("matrix", "Zone matrix"), ("usage", "Rule usage"), ("graphs", "Graphs"),
        ("files", "Reports & files"), ("history", "History"))
REPORT_SUFFIXES = (("_REPORT.html", "Interactive report", "html"), ("_FLOW_MATRIX.pdf", "PDF report", "pdf"),
                   ("_FLOW_MATRIX.xlsx", "Excel workbook", "xlsx"))


def db():
    return current_app.db


# ---------------------------------------------------------------------------
# Authentication
# ---------------------------------------------------------------------------

@bp.route("/login", methods=["GET", "POST"])
def login():
    """Sign in with a local account (progressive locks per user name and address, see login_throttle.py)."""
    if g.user is not None:
        return redirect(url_for("main.dashboard"))
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()[:64]  # Bounded: it is stored and used as a key.
        address = request.remote_addr or "?"
        guard = current_app.guard
        if wait := guard.wait(username, address):
            error = guard.message(wait)
        else:
            user = db().user(username=username)
            if security.check_password(user, request.form.get("password", "")):
                if db().mfa(user["id"])["enabled"]:  # Second step: the code of the authenticator app.
                    from flask import session

                    session["mfa"] = {"uid": user["id"], "until": time.time() + MFA_WAIT,
                                      "next": request.args.get("next") or ""}
                    return redirect(url_for("main.login_mfa"))
                guard.succeeded(username, address)
                security.login_user(user)
                db().touch_login(user["id"])
                db().add_event(username, "sign-in", address)
                return redirect(security.safe_next(request.args.get("next")))
            locked = guard.failed(username, address)
            db().add_event(username or "?", "failed sign-in", address)
            logging.warning(f"web: failed sign-in for {username!r} from {address}")
            error = guard.message(locked) if locked else "Invalid user name or password."
    sso_url = None
    if "pyfrc2g_oidc" in current_app.extensions:
        from pyfrc2g_web.oidc import sso_login_url

        sso_url = sso_login_url(request.args.get("next"))
    if error:
        flash(error, "error")  # Shown as a popup with this page.
    return render_template("login.html", no_users=db().count_users() == 0, sso_url=sso_url)


@bp.route("/login/mfa", methods=["GET", "POST"])
def login_mfa():
    """Second step of the sign-in: a TOTP code or a recovery code (throttled like the password)."""
    from flask import session

    from pyfrc2g_web import mfa

    pending = session.get("mfa")
    if g.user is not None or not pending or pending.get("until", 0) < time.time():
        session.pop("mfa", None)
        return redirect(url_for("main.login"))
    user = db().user(user_id=pending["uid"])
    if user is None or user.get("disabled"):  # Deleted or disabled between the two steps.
        session.pop("mfa", None)
        return redirect(url_for("main.login"))
    error = None
    if request.method == "POST":
        address, guard = request.remote_addr or "?", current_app.guard
        if wait := guard.wait(user["username"], address):
            error = guard.message(wait)
        else:
            code, state = request.form.get("code", ""), db().mfa(user["id"])
            step = (mfa.verify(state["secret"], code, state["last"], algorithm=state["algo"])
                    if state["secret"] else None)
            recovery = None if step is not None else mfa.match_recovery(code, state["recovery"])
            if (step is not None and db().use_totp_step(user["id"], step)) or recovery:
                if recovery:
                    left = [h for h in state["recovery"] if h != recovery]
                    db().set_recovery(user["id"], left)
                    db().add_event(user["username"], "recovery code used", f"{len(left)} left")
                guard.succeeded(user["username"], address)
                session.pop("mfa", None)
                security.login_user(user)
                db().touch_login(user["id"])
                db().add_event(user["username"], "sign-in", f"{address} (MFA)")
                return redirect(security.safe_next(pending.get("next")))
            locked = guard.failed(user["username"], address)
            db().add_event(user["username"], "failed sign-in", f"{address} (MFA)")
            error = guard.message(locked) if locked else "Invalid code."
    if error:
        flash(error, "error")
    return render_template("login_mfa.html")


@bp.route("/logout", methods=["POST"])
def logout():
    from flask import session

    if g.user:
        db().add_event(g.user["username"], "sign-out")
        if g.session_token:
            db().delete_sessions(token=g.session_token)  # The cookie must not work any more once signed out.
    session.clear()
    return redirect(url_for("main.login"))


@bp.route("/health")
def health():
    """Liveness probe for load balancers and containers."""
    return Response("ok", mimetype="text/plain")


@bp.route("/theme.css")
def theme_css():
    """The accent colour of the organisation as a stylesheet (the content security policy forbids inline styles)."""
    from pyfrc2g_web.services import branding

    css = branding.accent_css(db().settings().get("org_accent") or "")
    response = Response(css, mimetype="text/css")
    response.headers["Cache-Control"] = "no-cache"
    return response


@bp.route("/metrics")
def metrics():
    """Prometheus metrics, protected by the bearer token PYFRC2G_METRICS_TOKEN (404 when it is not set)."""
    import hmac
    import os

    from pyfrc2g_web.services import metrics as prometheus

    token = os.environ.get("PYFRC2G_METRICS_TOKEN", "").strip()
    if not token:
        abort(404)
    sent = request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not hmac.compare_digest(sent.encode(), token.encode()):
        return Response("unauthorized", status=401, headers={"WWW-Authenticate": "Bearer"})
    from pyfrc2g_web import __version__

    return Response(prometheus.render(db(), __version__), content_type=prometheus.CONTENT_TYPE,
                    headers={"Cache-Control": "no-store"})


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

def _visible_runs(limit, gateway=None):
    """Runs the user may see: all of them, or (scoped user) those of visible firewalls and their own."""
    if not firewall_access.is_restricted():
        return db().runs(limit=limit, gateway=gateway)
    names = firewall_access.visible_names(db())
    return db().runs(limit=limit, gateway=gateway, accept=lambda r: firewall_access.run_visible(db(), r, names))


def _filtered_gateways():
    """Gateways (with site, tags, description) matching the site / tag filters of the query string."""
    firewalls = db().firewalls()
    gateways = firewall_access.visible_gateways(db())  # Only the firewalls the user may see.
    sites = sorted({gw["site"] for gw in gateways if gw["site"]})
    tags = sorted({tag for gw in gateways for tag in gw["tags"]})
    site, tag = request.args.get("site", ""), request.args.get("tag", "")
    environment = request.args.get("env", "")
    if environment:
        gateways = [gw for gw in gateways if gw["environment"] == environment]
    if site:
        gateways = [gw for gw in gateways if gw["site"] == site]
    if tag:
        gateways = [gw for gw in gateways if tag in gw["tags"]]
    return firewalls, gateways, sites, tags, site, tag


def _by_environment(gateways):
    """Figures per environment (production, lab...) of the gateways shown; empty when none has an environment."""
    groups = {}
    for gw in gateways:
        groups.setdefault(gw["environment"] or "not set", []).append(gw)
    if set(groups) <= {"not set"}:
        return []
    order = {name: i for i, name in enumerate(("production", "pre-production", "staging", "lab", "not set"))}
    rows = []
    for name, items in sorted(groups.items(), key=lambda kv: order.get(kv[0], 99)):
        scores = [gw["score"] for gw in items if gw["score"] is not None]
        rows.append({"name": name, "firewalls": len(items), "rules": sum(gw["rules"] or 0 for gw in items),
                     "findings": sum(gw["findings"] or 0 for gw in items),
                     "critical": sum(gw["critical"] or 0 for gw in items),
                     "average": round(sum(scores) / len(scores)) if scores else None,
                     "worst": max(scores) if scores else None})
    return rows


@bp.route("/")
@login_required
def dashboard():
    firewalls, gateways, sites, tags, site, tag = _filtered_gateways()
    environments = sorted({gw["environment"] for gw in firewall_access.visible_gateways(db()) if gw["environment"]})
    by_environment = _by_environment(gateways)
    for gw in gateways:
        gw["history"] = db().score_history(gw["id"])
    runs = _visible_runs(8)
    scheduler = current_app.scheduler
    next_run = scheduler.next_run() if scheduler else None
    kpis = {
        "gateways": len(gateways),
        "rules": sum(gw["rules"] or 0 for gw in gateways),
        "findings": sum(gw["findings"] or 0 for gw in gateways),
        "critical": sum(gw["critical"] or 0 for gw in gateways),
        "average": round(sum(gw["score"] or 0 for gw in gateways) / len(gateways)) if gateways else None,
        "api": len([f for f in firewalls if f["enabled"]]),
    }
    from pyfrc2g_web.services import action_items

    visible = firewall_access.visible_gateways(db())
    todo = action_items.collect(db(), visible, runs, unrestricted=not firewall_access.is_restricted(),
                             can_audit=security.can("audit"), can_approve=security.can("approve_risk"),
                             can_attest=security.can("analyse"), username=g.user["username"],
                             reminder_days=current_app.config.get("RISK_REMINDER_DAYS", 14))
    from pyfrc2g_web.services import dashboard_export, dashboard_layout, onboarding, zone_map
    from pyfrc2g_web.services import score_targets as goals

    rules = db().settings().get("score_targets") or []
    shown = dashboard_layout.layout(db(), g.user)
    return render_template("dashboard.html", export_audiences=dashboard_export.AUDIENCES, target_rules=rules,
                           target_rows=goals.evaluate(gateways, rules, lambda gw: db().score_history(gw["id"], 60)),
                           over_names={r["name"] for r in goals.evaluate(gateways, rules) if r["over"]},
                           zone_map=(zone_map.build(dashboard_export.collect(db(), gateways))
                                     if "zone_map" in shown else None),
                           layout=dashboard_layout.layout(db(), g.user),
                           widgets=dashboard_layout.widgets(db(), g.user), role=g.user["role"], can_customize=True,
                           gateways=gateways, runs=runs, kpis=kpis, next_run=next_run, todo=todo,
                           steps=onboarding.visible(db()) if security.can("manage") else [],
                           schedule=db().settings().get("schedule"), sites=sites, tags=tags,
                           site=site, tag=tag, environments=environments, environment=request.args.get("env", ""),
                           by_environment=by_environment)


@bp.route("/dashboard/layout", methods=["POST"])
@login_required
def dashboard_layout():
    """Choose the blocks of the dashboard and their order (for this user only), or go back to the role default."""
    from pyfrc2g_web.services import dashboard_layout

    if request.form.get("reset"):
        dashboard_layout.reset(db(), g.user["id"])
        flash("Dashboard back to the default of your role.", "ok")
    elif dashboard_layout.save(db(), g.user["id"], request.form):
        flash("Dashboard saved.", "ok")
    else:
        flash("Keep at least one block.", "error")
    return redirect(url_for("main.dashboard"))


# ---------------------------------------------------------------------------
# Firewall (gateway) details
# ---------------------------------------------------------------------------

def _gateway_or_404(name):
    return firewall_access.require_gateway(name)  # Also 404 for a firewall outside the user scope.


def _selected_analysis(gateway):
    """Return (all analyses, the one selected by ?analysis=, defaulting to the latest)."""
    analyses = db().analyses(gateway["id"])
    if not analyses:
        return analyses, None
    wanted = request.args.get("analysis", type=int)
    chosen = next((a for a in analyses if a["id"] == wanted), analyses[0])
    return analyses, db().analysis(chosen["id"])


def _classify(artifacts, gateway_name):
    """Group the stored files of an analysis by kind for the Reports & files tab."""
    groups = {"reports": [], "interfaces": [], "csv": [], "graphs": [], "other": []}
    for item in artifacts:
        name = item["name"]
        report = next((label for suffix, label, _ in REPORT_SUFFIXES if name == f"{gateway_name}{suffix}"), None)
        if report:
            groups["reports"].append(dict(item, label=report))
        elif name.startswith("graphs/"):
            groups["graphs"].append(dict(item, label=name[len("graphs/"):-len(".svg")].replace("_", " ")))
        elif name.endswith("_FLOW_MATRIX.pdf"):
            groups["interfaces"].append(dict(item, label=name[len(gateway_name) + 1:-len("_FLOW_MATRIX.pdf")]))
        elif name.endswith(".csv"):
            groups["csv"].append(item)
        else:
            groups["other"].append(item)
    groups["graphs"].sort(key=lambda item: (item["name"] != "graphs/zones.svg", item["name"].lower()))
    return groups


@bp.route("/firewalls/<name>")
@login_required
def gateway(name):
    """Firewall page: one tab per view of the selected analysis."""
    gw = _gateway_or_404(name)
    tab = request.args.get("tab", "overview")
    if tab not in dict(TABS):
        tab = "overview"
    analyses, analysis = _selected_analysis(gw)
    if analysis:  # Expired accepted risks count again as soon as they expire.
        from pyfrc2g_web.services import accepted_risks as accepted

        accepted.apply(analysis["data"], db().exceptions(), gw["name"])
    artifacts = _classify(db().artifacts(analysis["id"]), gw["name"]) if analysis else None
    from pyfrc2g_web.services import ciso

    settings = db().settings()
    opts = ciso.options_of(db(), gw)
    ciso_info = {"configured": ciso.configured(settings), "auto": settings.get("ciso_auto"),
                 "evidence": ciso.evidence_for(settings, gw), "own": gw.get("ciso_evidence_id") or "",
                 "folder": ciso.folder_for(settings, gw, opts["site"]), "own_folder": gw.get("ciso_folder_id") or "",
                 "folder_origin": ciso.folder_origin(settings, gw, opts["site"]), "site": opts["site"],
                 "changes": ciso.changes_evidence_for(settings, opts),
                 "uploads": db().ciso_uploads(gateway=gw["name"], limit=20)}
    rules_view, rule_url = [], None
    if tab == "rules" and analysis:
        from pyfrc2g_web.services import rule_history

        history = rule_history.ensure(db(), gw["name"])
        for rule in analysis["data"].get("rules") or []:
            key = rule_history.key_of(rule)
            seen = history.get(key) or {}
            rules_view.append(dict(rule, **{"FIRST SEEN": (seen.get("first_seen") or "")[:10],
                                            "LAST CHANGED": (seen.get("last_changed") or "")[:10], "_key": key}))
        rule_url = lambda row: url_for("main.rule_detail", name=gw["name"], key=row["_key"])  # noqa: E731
    zone_levels = {}
    if tab == "matrix" and analysis:
        from pyfrc2g.analysis.zones import resolve_levels

        from pyfrc2g_web.services import zones

        matrix = analysis["data"].get("matrix") or {}
        zone_levels = resolve_levels(zones.gateway_levels(db(), gw),
                                     ((analysis["data"].get("maps") or {}).get("interface_map")),
                                     list(matrix.get("sources") or []) + list(matrix.get("destinations") or []))
    return render_template("gateway.html", gw=gw, tab=tab, tabs=TABS, analyses=analyses, analysis=analysis,
                           zone_levels=zone_levels, rules_view=rules_view, rule_url=rule_url,
                           ciso=ciso_info,
                           data=analysis["data"] if analysis else None, artifacts=artifacts,
                           history=db().score_history(gw["id"], 60),
                           score_target=_score_target(gw),
                           runs=_visible_runs(20, gw["name"]))


def _score_target(gw):
    from pyfrc2g_web.services import score_targets

    rules = db().settings().get("score_targets") or []
    target, why = score_targets.effective(gw, rules)
    rule = score_targets.effective_rule(gw, rules)
    return target, why, score_targets.trajectory(rule, gw.get("score"), db().score_history(gw["id"], 60))


@bp.route("/firewalls/<name>/files/<int:analysis_id>/<path:filename>")
@login_required
def artifact(name, analysis_id, filename):
    """Serve a stored file of an analysis, inline or as a download, with a restrictive CSP for HTML and SVG."""
    gw = _gateway_or_404(name)
    if not any(a["id"] == analysis_id for a in db().analyses(gw["id"])):
        abort(404)
    item = db().artifact(analysis_id, filename)
    if item is None:
        abort(404)
    mime = item["mime"] or "application/octet-stream"
    inline = mime in ("text/html", "application/pdf", "image/svg+xml", "text/csv") and not request.args.get("download")
    response = Response(item["content"], mimetype=mime)
    basename = filename.rsplit("/", 1)[-1].replace('"', "")
    response.headers["Content-Disposition"] = f'{"inline" if inline else "attachment"}; filename="{basename}"'
    if mime == "text/html":
        response.headers["Content-Security-Policy"] = security.REPORT_CSP
    elif mime == "image/svg+xml":
        response.headers["Content-Security-Policy"] = security.SVG_CSP
    elif mime == "text/csv" and inline:
        response.mimetype = "text/plain"
    return response


@bp.route("/firewalls/<name>/rule")
@login_required
def rule_detail(name):
    """Everything about one rule (?key=): a page, or only the panel (?partial=1) for the side drawer."""
    from pyfrc2g_web.services import accepted_risks as accepted
    from pyfrc2g_web.services import rule_detail

    gw = _gateway_or_404(name)
    key = request.args.get("key", "")
    analyses, analysis = _selected_analysis(gw)
    if analysis is None or not key:
        abort(404)
    data = accepted.apply(analysis["data"], db().exceptions(), gw["name"])
    detail = rule_detail.build(db(), gw, data, key)
    if detail is None:
        abort(404)
    template = "rule_panel.html" if request.args.get("partial") else "rule_detail.html"
    return render_template(template, gw=gw, d=detail, analysis=analysis, partial=bool(request.args.get("partial")))


@bp.route("/firewalls/<name>/baseline", methods=["POST"])
@permission_required("propose_risk")
def accept_baseline(name):
    """
    Accept the current state of a firewall as a baseline: every active finding of the analysis (CRITICAL ones only if
    asked) becomes ONE accepted risk with a justification and an end date. The findings that appear later are not in
    it. The approval rules are those of any accepted risk.
    """
    import re
    from datetime import date

    from pyfrc2g.analysis.exceptions import finding_ref

    from pyfrc2g_web.services import accepted_risks as accepted

    gw = _gateway_or_404(name)
    analysis = db().analysis(request.form.get("analysis_id", type=int) or 0)
    if analysis is None or analysis["gateway_id"] != gw["id"]:
        abort(404)
    data = accepted.apply(analysis["data"], db().exceptions(), gw["name"])
    reason = request.form.get("reason", "").strip()
    expires = request.form.get("expires", "").strip()
    include = request.form.get("include_critical") == "1"
    keys = sorted({finding_ref(f) for f in data["audit"] if include or f.get("SEVERITY") != "CRITICAL"})
    left_out = sum(1 for f in data["audit"] if f.get("SEVERITY") == "CRITICAL") if not include else 0
    if not reason or len(reason) > 500:
        flash("Give the justification (500 characters max).", "error")
    elif not re.match(r"^\d{4}-\d{2}-\d{2}$", expires) or expires <= date.today().isoformat():
        flash("A baseline needs a future end date (YYYY-MM-DD): it is a debt to pay down.", "error")
    elif not keys:
        flash("No finding to put in a baseline.", "error")
    else:
        approve_now = security.can("approve_risk") and not current_app.config.get("RISK_FOUR_EYES")
        text = f"Baseline of {date.today().isoformat()} ({len(keys)} findings): {reason}"
        db().add_exception(name, "BASELINE", "", text, request.form.get("owner", "").strip()[:64], expires,
                           g.user["username"], approver=g.user["username"] if approve_now else None, keys=keys)
        db().add_event(g.user["username"], "baseline accepted" if approve_now else "baseline proposed",
                       f"{name}: {len(keys)} finding(s) until {expires}")
        note = f" {left_out} CRITICAL finding(s) left out." if left_out else ""
        if not approve_now:
            flash("Baseline proposed: it counts once an administrator approves it (Administration > Accepted risks)."
                  + note, "ok")
        else:
            accepted.refresh(db(), {name})
            run_id = accepted.regenerate(current_app, db(), {name}, g.user["id"])
            flash(f"Baseline accepted: {len(keys)} findings until {expires}." + note
                  + (" The reports are being regenerated." if run_id else ""), "ok")
            if run_id:
                return redirect(url_for("main.run", run_id=run_id))
    return redirect(url_for("main.gateway", name=name, tab="audit"))


@bp.route("/firewalls/<name>/accept", methods=["POST"])
@permission_required("propose_risk")
def accept_finding(name):
    """
    Accept a finding of the Audit tab (justification, owner, optional expiry). An administrator's
    acceptance applies at once; an operator's is a proposal waiting for an administrator's decision
    (and with PYFRC2G_RISK_FOUR_EYES=1 an administrator's too, to be approved by another one).
    """
    import re
    from datetime import date

    from pyfrc2g_web.services import accepted_risks as accepted

    gw = _gateway_or_404(name)
    analysis = db().analysis(request.form.get("analysis_id", type=int) or 0)
    if analysis is None or analysis["gateway_id"] != gw["id"]:
        abort(404)
    data = accepted.apply(analysis["data"], db().exceptions(), gw["name"])
    index = request.form.get("finding", type=int)
    if index is None or not 0 <= index < len(data["audit"]):
        flash("Choose the finding to accept.", "error")
        return redirect(url_for("main.gateway", name=name, tab="audit"))
    finding = data["audit"][index]
    reason = request.form.get("reason", "").strip()
    owner = request.form.get("owner", "").strip()[:64]
    expires = request.form.get("expires", "").strip()
    if not reason or len(reason) > 500:
        flash("Give the justification (500 characters max).", "error")
    elif expires and (not re.match(r"^\d{4}-\d{2}-\d{2}$", expires) or expires < date.today().isoformat()):
        flash("Expiry: a future date (YYYY-MM-DD), or empty for no expiry.", "error")
    else:
        scope = request.form.get("scope", "rule")
        everywhere = request.form.get("where") == "all"
        if everywhere and firewall_access.is_restricted():
            abort(403)  # A scoped user cannot decide for firewalls outside the scope.
        key = accepted.rule_key(finding) if scope == "rule" else ""
        approve_now = security.can("approve_risk") and not current_app.config.get("RISK_FOUR_EYES")
        db().add_exception(None if everywhere else name, finding["CHECK"], key, reason, owner, expires,
                           g.user["username"], approver=g.user["username"] if approve_now else None)
        if not approve_now:
            db().add_event(g.user["username"], "risk proposed",
                           f"{finding['CHECK']} on {'all firewalls' if everywhere else name}")
            flash("Acceptance proposed: it counts once an administrator approves it "
                  "(Administration > Accepted risks).", "ok")
            return redirect(url_for("main.gateway", name=name, tab="audit"))
        accepted.refresh(db(), None if everywhere else {name})
        db().add_event(g.user["username"], "risk accepted",
                       f"{finding['CHECK']} on {'all firewalls' if everywhere else name}")
        run_id = accepted.regenerate(current_app, db(), None if everywhere else {name}, g.user["id"])
        flash("Risk accepted: the finding no longer counts in the score."
              + (" The PDF, HTML and Excel reports are being regenerated." if run_id else ""), "ok")
        if run_id:
            return redirect(url_for("main.run", run_id=run_id))
    return redirect(url_for("main.gateway", name=name, tab="audit"))


@bp.route("/firewalls/<name>/ciso", methods=["POST"])
@admin_required
def send_to_ciso(name):
    """Queue the upload of the PDF report of an analysis to CISO Assistant."""
    from pyfrc2g_web.services import ciso

    gw = _gateway_or_404(name)
    analysis_id = request.form.get("analysis_id", type=int)
    if not any(a["id"] == analysis_id for a in db().analyses(gw["id"])):
        abort(404)
    settings = db().settings()
    if not ciso.configured(settings):
        flash("CISO Assistant is not configured: Administration > CISO Assistant.", "error")
        return redirect(url_for("main.gateway", name=name, tab="files"))
    if not ciso.evidence_for(settings, gw):
        flash("No evidence id for this firewall: set one below or a default one in Administration > CISO Assistant.",
              "error")
        return redirect(url_for("main.gateway", name=name, tab="files"))
    run_id = current_app.runner.submit("ciso", f"CISO Assistant upload of {name} (analysis #{analysis_id})",
                                       [{"kind": "ciso", "analysis_id": analysis_id, "gateway": name,
                                         "username": g.user["username"]}], g.user["id"])
    return redirect(url_for("main.run", run_id=run_id))


@bp.route("/firewalls/<name>/ciso-evidence", methods=["POST"])
@admin_required
def ciso_evidence(name):
    """Set the CISO Assistant evidence and folder ids of a firewall."""
    import re

    gw = _gateway_or_404(name)
    evidence = request.form.get("evidence_id", "").strip()
    folder = request.form.get("folder_id", "").strip()
    if any(value and not re.match(r"^[A-Za-z0-9._:-]{1,64}$", value) for value in (evidence, folder)):
        flash("Evidence and folder ids: letters, digits, '-', '_', '.' or ':' only.", "error")
    else:
        firewall = db().firewall(gw["firewall_id"]) if gw.get("firewall_id") else None
        if firewall:  # API firewall: its settings hold the ids used by the next analyses.
            firewall["config"].update(ciso_evidence_id=evidence, ciso_folder_id=folder)
            db().save_firewall(firewall["id"], firewall["name"], firewall["type"], firewall["enabled"],
                               firewall["config"])
            db().set_gateway_evidence(gw["id"], evidence, folder)
        elif gw.get("options") is not None:  # Configuration file with its own settings.
            db().set_gateway_options(gw["id"], dict(gw["options"], ciso_evidence_id=evidence,
                                                    ciso_folder_id=folder))
        else:
            db().set_gateway_evidence(gw["id"], evidence, folder)
        db().add_event(g.user["username"], "CISO Assistant evidence set",
                       f"{name}: evidence {evidence or '(default)'}, folder {folder or '(default)'}")
        flash(f"CISO Assistant of {name}: evidence {evidence or 'default'}, folder {folder or 'default'}.", "ok")
    return redirect(url_for("main.gateway", name=name, tab="files"))


@bp.route("/firewalls/<name>/settings", methods=["GET", "POST"])
@admin_required
def gateway_settings(name):
    """Own settings of a gateway analysed from a configuration file (backup)."""
    from pyfrc2g_web.services import firewall_options

    gw = _gateway_or_404(name)
    if gw["kind"] != "upload":
        if gw.get("firewall_id"):
            return redirect(url_for("admin.firewall", firewall_id=gw["firewall_id"]))
        abort(404)
    old = firewall_options.options({"config": gw.get("options") or {}})
    errors = []
    if request.method == "POST":
        values = firewall_options.parse_form(request.form, old, errors, backup=True)
        if not errors:
            db().set_gateway_options(gw["id"], values)
            if values.get("zone_levels", "") != (old.get("zone_levels") or ""):
                from pyfrc2g_web.admin import apply_zone_levels

                apply_zone_levels({name}, g.user["id"])
                flash("Trust zones applied: the findings are updated, the reports are being regenerated.", "ok")
            db().add_event(g.user["username"], "gateway settings updated", name)
            if request.form.get("analyse") == "1" and gw.get("upload_id"):
                flash(f"Settings of {name} saved.", "ok")
                run_id = current_app.runner.submit("upload", f"Analysis of {name}",
                                                   [{"kind": "upload", "upload_id": gw["upload_id"]}], g.user["id"])
                return redirect(url_for("main.run", run_id=run_id))
            flash(f"Settings of {name} saved: they apply to the next analysis of its configuration file.", "ok")
            return redirect(url_for("main.gateway", name=name))
        for error in errors:
            flash(error, "error")
        old = dict(old, **{k: v for k, v in values.items()})
    from pyfrc2g_web.services import zones

    settings = db().settings()
    zone_rows = zones.rows(old.get("zone_levels") or "", zones.known(db(), [gw]))
    return render_template("gateway_settings.html", gw=gw, o=old, settings=settings, zone_rows=zone_rows,
                           inherited=zones.inherited(settings, zone_rows))


@bp.route("/firewalls/<name>/delete", methods=["POST"])
@admin_required
def delete_gateway(name):
    """Delete a firewall with all its stored analyses."""
    gw = _gateway_or_404(name)
    db().delete_gateway(gw["id"])
    db().add_event(g.user["username"], "firewall data deleted", name)
    flash(f"All analyses of {name} were deleted.", "ok")
    return redirect(url_for("main.dashboard"))


# ---------------------------------------------------------------------------
# Uploads and runs
# ---------------------------------------------------------------------------

def _upload_hints(form):
    """Name, site and CISO Assistant ids given with an uploaded file -> ({key: value}, error)."""
    import re

    hints = {key: form.get(key, "").strip() for key in ("name", "site", "ciso_folder_id", "ciso_evidence_id")}
    if hints["name"] and not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$", hints["name"]):
        return {}, "Firewall name: letters, digits, '.', '_' or '-' (64 characters max)."
    if len(hints["site"]) > 64:
        return {}, "Site: 64 characters max."
    for key in ("ciso_folder_id", "ciso_evidence_id"):
        if hints[key] and not re.match(r"^[A-Za-z0-9._:-]{1,64}$", hints[key]):
            return {}, "CISO Assistant ids: letters, digits, '-', '_', '.' or ':' only."
    return {key: value for key, value in hints.items() if value}, None


@bp.route("/uploads", methods=["GET", "POST"])
@login_required
def uploads():
    """List uploaded configuration files (GET) or upload one and queue its analysis (POST)."""
    from pyfrc2g.inputs import FORMATS

    if request.method == "POST":
        if not security.can("analyse") or firewall_access.is_restricted():
            abort(403)  # A file may create a firewall outside the scope of a scoped user.
        file = request.files.get("file")
        fmt = request.form.get("format", "auto")
        if fmt not in FORMATS:
            abort(400, "Unknown format.")
        if not file or not file.filename:
            flash("Choose a file to analyse.", "error")
            return redirect(url_for("main.uploads"))
        content = file.read()
        if not content:
            flash("The file is empty.", "error")
            return redirect(url_for("main.uploads"))
        from pyfrc2g_web import jobs

        filename, content = jobs.slim_upload(file.filename, content)
        hints, problem = _upload_hints(request.form)
        if problem:
            flash(problem, "error")
            return redirect(url_for("main.uploads"))
        db().prune_uploads()  # Files replaced by a newer upload of the same firewall free their space first.
        count, used = db().upload_usage()
        quota = current_app.config.get("UPLOAD_QUOTA_MB", 0) * 1024 * 1024
        if quota and used + len(content) > quota:
            flash(f"Storage quota reached: {used // 1048576} of {quota // 1048576} MB used by {count} file(s). "
                  "Delete a firewall's data or raise PYFRC2G_UPLOAD_QUOTA_MB.", "error")
            return redirect(url_for("main.uploads"))
        upload_id = db().add_upload(g.user["id"], filename, fmt, content)
        db().add_event(g.user["username"], "upload", f"{filename} ({len(content)} bytes)"
                       + (f", extracted from {file.filename}" if filename != file.filename else ""))
        run_id = current_app.runner.submit("upload", f"Analysis of {hints.get('name') or filename}",
                                           [{"kind": "upload", "upload_id": upload_id, **hints}], g.user["id"])
        return redirect(url_for("main.run", run_id=run_id))
    from pyfrc2g_web.services import ciso

    settings = db().settings()
    items = db().uploads()
    if firewall_access.is_restricted():
        allowed = {gw["upload_id"] for gw in firewall_access.visible_gateways(db()) if gw.get("upload_id")}
        items = [u for u in items if u["id"] in allowed]
    count, used = db().upload_usage()
    return render_template("uploads.html", uploads=items, formats=FORMATS, usage=(count, used),
                           quota=current_app.config.get("UPLOAD_QUOTA_MB", 0),
                           sites=sorted(settings.get("ciso_site_folders") or {}), ciso=ciso.configured(settings))


@bp.route("/uploads/<int:upload_id>/analyse", methods=["POST"])
@permission_required("analyse")
def reanalyse_upload(upload_id):
    """Queue a new analysis of a stored upload."""
    upload = db().upload(upload_id)
    if upload is None:
        abort(404)
    if firewall_access.is_restricted() and not any(gw.get("upload_id") == upload_id
                                          for gw in firewall_access.visible_gateways(db())):
        abort(404)
    run_id = current_app.runner.submit("upload", f"Analysis of {upload['filename']}",
                                       [{"kind": "upload", "upload_id": upload_id}], g.user["id"])
    return redirect(url_for("main.run", run_id=run_id))


@bp.route("/analyse", methods=["POST"])
@permission_required("analyse")
def analyse():
    """Queue an API analysis of one enabled firewall, or of all of them."""
    firewall_id = request.form.get("firewall_id", type=int)
    allowed = {gw["firewall_id"] for gw in firewall_access.visible_gateways(db()) if gw.get("firewall_id")} \
        if firewall_access.is_restricted() else None
    firewalls = [f for f in db().firewalls() if f["enabled"] and (firewall_id is None or f["id"] == firewall_id)
                 and (allowed is None or f["id"] in allowed)]
    if not firewalls:
        flash("No enabled firewall to analyse: add one in Administration > Firewalls.", "error")
        return redirect(security.safe_referrer(url_for("main.dashboard")))
    force = request.form.get("force") == "1"
    label = firewalls[0]["name"] if len(firewalls) == 1 else f"{len(firewalls)} firewalls"
    run_id = current_app.runner.submit("manual", f"API analysis of {label}",
                                       [{"kind": "api", "firewall_id": f["id"], "force": force} for f in firewalls],
                                       g.user["id"])
    db().add_event(g.user["username"], "analysis started", label)
    return redirect(url_for("main.run", run_id=run_id))


# ---------------------------------------------------------------------------
# Trends over time
# ---------------------------------------------------------------------------

@bp.route("/trends")
@login_required
def trends():
    """Risk score, findings and permissive rules of each firewall over its stored analyses."""
    limit = request.args.get("last", 60, type=int)
    limit = limit if limit in (10, 30, 60, 120) else 60
    wanted = request.args.get("firewall", "")
    gateways = firewall_access.visible_gateways(db())
    names = [gw["name"] for gw in gateways]
    items = []
    for gw in gateways:
        if wanted and gw["name"] != wanted:
            continue
        points = db().trend(gw["id"], limit)
        if not points:
            continue
        first, last = points[0], points[-1]
        delta = {key: (last[key] - first[key]) if first.get(key) is not None and last.get(key) is not None else None
                 for key in ("score", "findings", "permissive")}
        for point in points:  # Serious findings = critical + high.
            known = point["findings"] is not None
            point["serious"] = (point["critical"] or 0) + (point["high"] or 0) if known else None
        items.append({"gw": gw, "points": points, "delta": delta, "last": last})
    return render_template("trends.html", items=items, names=names, wanted=wanted, limit=limit)


@bp.route("/ui/mode", methods=["POST"])
@login_required
def ui_mode():
    """Simple or expert view of the menu, for the signed-in user only."""
    from pyfrc2g_web import navigation

    mode = request.form.get("mode", "")
    if mode in navigation.MODES:
        db().set_meta(navigation.mode_key(g.user["id"]), mode)
        flash("Expert view: every tab is shown." if mode == "expert" else
              "Simple view: the occasional tabs are folded behind More.", "ok")
    return redirect(security.safe_referrer(url_for("main.dashboard")))


@bp.route("/onboarding/dismiss", methods=["POST"])
@permission_required("manage")
def onboarding_dismiss():
    db().set_meta("onboarding:dismissed", "1")
    return redirect(url_for("main.dashboard"))


# ---------------------------------------------------------------------------
# In-app inbox
# ---------------------------------------------------------------------------

@bp.route("/inbox", methods=["GET", "POST"])
@login_required
def inbox_page():
    """What waits for a person (mentions, assignments, changes to validate, accepted risks, expiries...): read, then
    mark as read. A user limited to some firewalls only gets the notices addressed to them."""
    from pyfrc2g_web.services import inbox

    restricted = firewall_access.is_restricted()
    if request.method == "POST":
        if not restricted:
            db().inbox_mark(g.user["id"])
        db().read_notices(g.user["username"])
        return redirect(url_for("main.inbox_page"))
    mine = db().notices(g.user["username"])
    listed = [] if restricted else inbox.items(db(), g.user["id"], security.can)
    unread = sum(1 for i in listed if i["unread"]) + sum(1 for n in mine if n["unread"])
    return render_template("inbox.html", items=listed, notices=mine, unread=unread)


# ---------------------------------------------------------------------------
# Executive report
# ---------------------------------------------------------------------------

@bp.route("/executive")
@bp.route("/executive.pdf", endpoint="executive_pdf")
@login_required
def executive_report():
    """One-page summary for managers: on screen (printable) or as a PDF; the firewalls the user may see only."""
    from datetime import datetime

    from pyfrc2g_web.services import executive_report

    _, gateways, _, _, site, tag = _filtered_gateways()
    environment = request.args.get("env", "")
    report = executive_report.build(db(), gateways, include_global_exceptions=not firewall_access.is_restricted())
    scope = " · ".join(part for part in (f"environment {environment}" if environment else "",
                                         f"site {site}" if site else "", f"tag {tag}" if tag else "") if part)
    if request.endpoint == "main.executive_pdf":
        db().add_event(g.user["username"], "export", f"executive report {scope or 'all firewalls'}")
        from pyfrc2g_web.services import branding

        response = Response(executive_report.to_pdf(report, scope or "all firewalls", branding.get(db().settings())),
                            mimetype="application/pdf")
        response.headers["Content-Disposition"] = (
            f'attachment; filename="pyfrc2g-executive-{datetime.now():%Y%m%d}.pdf"')
        return response
    return render_template("executive.html", r=report, scope=scope, site=site, tag=tag, environment=environment,
                           environments=sorted({gw["environment"] for gw in firewall_access.visible_gateways(db())
                                                if gw["environment"]}),
                           sites=sorted({gw["site"] for gw in firewall_access.visible_gateways(db()) if gw["site"]}))


# ---------------------------------------------------------------------------
# Validation of the rule changes
# ---------------------------------------------------------------------------

@bp.route("/changes", methods=["GET", "POST"])
@login_required
def change_review():
    """Rule changes found by the analyses: validate them (ticket, comment) or reject them (to revert)."""
    from pyfrc2g_web.services import change_review

    names = firewall_access.visible_names(db())
    if request.method == "POST":
        if not security.can("analyse"):
            abort(403)
        decision = request.form.get("decision")
        if decision not in ("approve", "reject"):
            abort(400)
        ids = [int(v) for v in request.form.getlist("ids") if v.isdigit()][:500]
        ticket = request.form.get("ticket", "").strip()[:64]
        comment = request.form.get("comment", "").strip()[:500]
        done = db().decide_change_reviews(ids, "approved" if decision == "approve" else "rejected",
                                          g.user["username"], ticket, comment, gateways=names)
        if not done:
            flash("Select at least one pending change.", "error")
        else:
            for name in sorted({item["gateway"] for item in done}):
                count = sum(1 for item in done if item["gateway"] == name)
                db().add_event(g.user["username"], "changes validated" if decision == "approve" else "changes rejected",
                               f"{name}: {count} rule change(s)" + (f", ticket {ticket}" if ticket else ""))
            flash(f"{len(done)} change(s) {'validated' if decision == 'approve' else 'rejected: to revert'}.", "ok")
        return redirect(url_for("main.change_review", status=request.args.get("status", "pending")))
    status = request.args.get("status", "pending")
    status = status if status in dict(change_review.STATUSES) or status == "all" else "pending"
    firewall = request.args.get("firewall", "")
    everything = db().change_reviews(None, names)
    items = [i for i in everything if (status == "all" or i["status"] == status)
             and (not firewall or i["gateway"] == firewall)]
    for item in items:
        item["age"] = change_review.age_days(item)
        item["overdue"] = change_review.is_overdue(item)
    return render_template("change_review.html", items=items, status=status, firewall=firewall,
                           counts=change_review.counts(everything), statuses=change_review.STATUSES,
                           names=sorted({i["gateway"] for i in everything}), overdue_days=change_review.OVERDUE_DAYS)


# ---------------------------------------------------------------------------
# Global search
# ---------------------------------------------------------------------------

@bp.route("/search")
@login_required
def search_page():
    """Search the firewalls, rules, NAT, findings, aliases, accepted risks and remediation items the user may see."""
    from pyfrc2g_web.services import search

    query = request.args.get("q", "").strip()[:search.MAX_QUERY]
    sections, info = None, {"searched": 0, "skipped": []}
    if query:
        sections, info = search.run(db(), firewall_access.visible_gateways(db()), query,
                                    allow_exceptions=security.can("audit") and not firewall_access.is_restricted())
        sections["pages"] = {"total": 0, "hits": search.pages(
            query, lambda need: (not firewall_access.is_restricted()) if need == "unrestricted" else (
                security.can(need) and (need != "audit" or not firewall_access.is_restricted())))}
        sections["pages"]["total"] = len(sections["pages"]["hits"])
    return render_template("search.html", query=query, sections=sections, labels=dict(search.SECTIONS), info=info,
                           total=sum(s["total"] for s in sections.values()) if sections else 0)


# ---------------------------------------------------------------------------
# Comparison of two analyses
# ---------------------------------------------------------------------------

def _compare_side(value):
    """'firewall|analysis id' (or 'firewall' = latest analysis) -> (gateway, analysis) or (None, None)."""
    name, _, analysis_id = (value or "").partition("|")
    gw = next((x for x in firewall_access.visible_gateways(db()) if x["name"] == name), None)
    if gw is None:
        return None, None
    analyses = db().analyses(gw["id"])
    wanted = int(analysis_id) if analysis_id.isascii() and analysis_id.isdigit() else None
    chosen = next((a for a in analyses if a["id"] == wanted), analyses[0] if analyses else None)
    return gw, (db().analysis(chosen["id"]) if chosen else None)


def _finding_keys(data):
    """Index the audit findings by (check, rule)."""
    return {(f["CHECK"], f["RULE"]): f for f in data.get("audit") or []}


@bp.route("/reference", methods=["GET", "POST"])
@login_required
def reference():
    """Every firewall against a reference: one firewall taken as the model, or the average of the fleet."""
    from pyfrc2g_web.services import dashboard_export
    from pyfrc2g_web.services import reference_comparison as ref

    visible = firewall_access.visible_gateways(db())
    names = [gw["name"] for gw in visible]
    if request.method == "POST":
        if not security.can("manage"):
            abort(403)
        chosen = request.form.get("reference", "")
        if chosen and chosen not in {gw["name"] for gw in db().gateways()}:
            abort(400)
        db().save_settings({"reference_firewall": chosen})
        db().add_event(g.user["username"], "reference changed", chosen or "fleet average")
        flash(f"Reference: {chosen}." if chosen else "Reference: the average of the fleet.", "ok")
        return redirect(url_for("main.reference"))
    saved = db().settings().get("reference_firewall") or ""
    chosen = request.args.get("reference", saved)
    if chosen and chosen not in names:
        chosen = ""
    result = ref.build(dashboard_export.collect(db(), visible), chosen or None)
    return render_template("reference.html", result=result, names=names, chosen=chosen, saved=saved)


@bp.route("/compare")
@login_required
def compare():
    """Show the differences between two analyses (rules, NAT, findings)."""
    from pyfrc2g.analysis.compare import compare_nat, compare_rules

    from pyfrc2g_web.services import accepted_risks as accepted

    choices = []
    for gw in firewall_access.visible_gateways(db()):
        choices.append({"name": gw["name"], "analyses": db().analyses(gw["id"])})
    gw_a, analysis_a = _compare_side(request.args.get("a"))
    gw_b, analysis_b = _compare_side(request.args.get("b"))
    result = None
    if analysis_a and analysis_b:
        exceptions = db().exceptions()
        a, b = (accepted.apply(x["data"], exceptions, gw["name"]) for x, gw in
                ((analysis_a, gw_a), (analysis_b, gw_b)))
        diff = compare_rules(a.get("rules") or [], b.get("rules") or []) + \
            compare_nat(a.get("nat") or [], b.get("nat") or [])
        keys_a, keys_b = _finding_keys(a), _finding_keys(b)
        findings = [dict(f, DIFFERENCE="ONLY IN A") for k, f in keys_a.items() if k not in keys_b] + \
                   [dict(f, DIFFERENCE="ONLY IN B") for k, f in keys_b.items() if k not in keys_a]
        accepted_a = {(f["CHECK"], f["RULE"]): f for f in a.get("accepted") or []}
        accepted_b = {(f["CHECK"], f["RULE"]): f for f in b.get("accepted") or []}
        accepted_diff = [dict(f, DIFFERENCE="ONLY IN A") for k, f in accepted_a.items() if k not in accepted_b] + \
                        [dict(f, DIFFERENCE="ONLY IN B") for k, f in accepted_b.items() if k not in accepted_a]
        counts = {}
        for item in diff:
            counts[item["DIFFERENCE"]] = counts.get(item["DIFFERENCE"], 0) + 1
        result = {"a": a, "b": b, "diff": diff, "findings": findings, "counts": counts, "accepted": accepted_diff,
                  "label_a": f"{gw_a['name']} #{analysis_a['id']}", "label_b": f"{gw_b['name']} #{analysis_b['id']}"}
    return render_template("compare.html", choices=choices, result=result,
                           a=f"{gw_a['name']}|{analysis_a['id']}" if analysis_a else request.args.get("a", ""),
                           b=f"{gw_b['name']}|{analysis_b['id']}" if analysis_b else request.args.get("b", ""))


# ---------------------------------------------------------------------------
# Export of the dashboard (Excel / PDF)
# ---------------------------------------------------------------------------

@bp.route("/firewalls/<name>/findings.<fmt>")
@login_required
def findings_export(name, fmt):
    """The findings of the latest analysis as SARIF 2.1.0 (fmt "sarif") or OSCAL assessment results ("oscal")."""
    from pyfrc2g_web.services import findings_export

    gw = _gateway_or_404(name)
    data = _latest_data(gw)
    if fmt not in findings_export.FORMATS or data is None:
        abort(404)
    content, mime, filename = findings_export.build(fmt, gw["name"], data)
    db().add_event(g.user["username"], "export", f"{fmt} {gw['name']}")
    response = Response(content, mimetype=mime)
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return response


@bp.route("/export.<fmt>")
@login_required
def export(fmt):
    """Download the dashboard (same site / tag filters) as an Excel or PDF report for an audience: technical (default),
    management or auditor."""
    from datetime import datetime

    from pyfrc2g_web.services import branding, dashboard_export

    if fmt not in ("xlsx", "pdf"):
        abort(404)
    audience = request.args.get("audience", "technical")
    if audience not in dashboard_export.AUDIENCE_KEYS:
        abort(400)
    _, gateways, _, _, site, tag = _filtered_gateways()
    scope = " · ".join(part for part in (f"site {site}" if site else "", f"tag {tag}" if tag else "") if part)
    logo = branding.get(db().settings())
    if audience == "management" and fmt == "pdf":  # The executive report is the management PDF.
        from pyfrc2g_web.services import executive_report

        report = executive_report.build(db(), gateways, include_global_exceptions=not firewall_access.is_restricted())
        content, mime = executive_report.to_pdf(report, scope or "all firewalls", logo), "application/pdf"
    else:
        items = dashboard_export.collect(db(), gateways)
        content, mime = dashboard_export.build(fmt, items, scope or "all firewalls", logo, audience,
                                      dashboard_export.extras(db(), items, audience))
    db().add_event(g.user["username"], "export", f"{audience} {fmt} {scope or 'all firewalls'}")
    response = Response(content, mimetype=mime)
    name = "report" if audience == "technical" else audience
    response.headers["Content-Disposition"] = (
        f'attachment; filename="pyfrc2g-{name}-{datetime.now():%Y%m%d}.{fmt}"')
    return response


# ---------------------------------------------------------------------------
# Remediation of the findings
# ---------------------------------------------------------------------------

_DATE = __import__("re").compile(r"^\d{4}-\d{2}-\d{2}$")


def _clean_due(value):
    """'' (no due date) or the date if it is a valid YYYY-MM-DD, else None."""
    from datetime import date

    value = (value or "").strip()
    if not value:
        return ""
    try:
        return date.fromisoformat(value).isoformat() if _DATE.match(value) else None
    except ValueError:
        return None


@bp.route("/firewalls/<name>/track", methods=["POST"])
@permission_required("analyse")
def track_finding(name):
    """Assign a finding of the Audit tab to somebody, with a due date: it is followed until it disappears."""
    from pyfrc2g_web.services import accepted_risks as accepted

    gw = _gateway_or_404(name)
    analysis = db().analysis(request.form.get("analysis_id", type=int) or 0)
    if analysis is None or analysis["gateway_id"] != gw["id"]:
        abort(404)
    data = accepted.apply(analysis["data"], db().exceptions(), gw["name"])
    indexes = sorted({int(i) for i in request.form.getlist("finding") if i.isdigit()
                      and int(i) < len(data["audit"])})
    due = _clean_due(request.form.get("due"))
    proposed = False
    if not indexes:
        flash("Tick the findings to follow.", "error")
    elif due is None:
        flash("Due date: YYYY-MM-DD, or empty.", "error")
    else:
        assignee, away = _resolve_assignee(request.form.get("assignee", "").strip()[:64] or g.user["username"])
        note = request.form.get("note", "").strip()[:500]
        settings = db().settings()
        for index in indexes:
            finding = data["audit"][index]
            key = remediation.finding_key(finding)
            own_due = due or sla.default_due(settings, finding.get("SEVERITY", "")) or None
            proposed = proposed or (not due and bool(own_due))
            item_id = db().track_finding(gw["name"], key[0], key[1], finding.get("SEVERITY", ""),
                                         finding.get("RULE", "")[:300], assignee, own_due, note,
                                         g.user["username"])
            db().add_remediation_comment(item_id, g.user["username"], f"started following this finding, assigned to "
                                         f"{assignee}" + (f", due {own_due}" if own_due else "")
                                         + (f" ({away} is away)" if away else ""), "event")
            if assignee.lower() != g.user["username"].lower():
                _tell_assignee(db().remediation(item_id), assignee, g.user["username"])
        db().add_event(g.user["username"], "finding tracked",
                       f"{gw['name']}: {len(indexes)} finding(s) assigned to {assignee}")
        flash(f"{len(indexes)} finding(s) assigned to {assignee}"
              + (f" (instead of {away}, who is away)" if away else "")
              + (". The due date follows the time limit of each severity." if proposed else "."), "ok")
        return redirect(url_for("main.remediation_list"))
    return redirect(url_for("main.gateway", name=name, tab="audit"))


@bp.route("/reviews", methods=["GET", "POST"])
@login_required
def review_plans():
    """Periodic reviews ("review the DMZ rules every 90 days"): owner, next due date, mark done."""
    from datetime import date

    from pyfrc2g_web.services import review_plans

    names = firewall_access.visible_names(db())
    known = {gw["name"] for gw in db().gateways()}
    if request.method == "POST":
        if not security.can("analyse"):
            abort(403)
        action = request.form.get("action", "create")
        if action == "create":
            values, error = review_plans.validate(request.form, names)
            if error:
                flash(error, "error")
            else:
                db().add_review_plan(values["gateway"], values["scope"], values["title"], values["owner"],
                                     values["period"], values["next_due"], values["note"], g.user["username"])
                db().add_event(g.user["username"], "review plan created", values["title"])
                flash("Review planned.", "ok")
        else:
            plan = db().review_plan(request.form.get("id", type=int) or 0)
            if plan is None or not review_plans.visible(plan, names, known, firewall_access.is_restricted()):
                abort(404)
            if action == "done":
                today = date.today()
                db().complete_review_plan(plan["id"], today.isoformat(),
                                          review_plans.next_after(today, plan["period_days"]), g.user["username"],
                                          request.form.get("note", "").strip()[:500])
                db().add_event(g.user["username"], "review done", plan["title"])
                flash("Review done: the next one is planned.", "ok")
            elif action == "pause":
                db().update_review_plan(plan["id"], enabled=0 if plan["enabled"] else 1)
            elif action == "delete":
                db().delete_review_plan(plan["id"])
                db().add_event(g.user["username"], "review plan deleted", plan["title"])
                flash("Review plan deleted.", "ok")
        return redirect(url_for("main.review_plans"))
    plans = [p for p in db().review_plans() if review_plans.visible(p, names, known, firewall_access.is_restricted())]
    for plan in plans:
        plan["state"], plan["left"] = review_plans.status(plan)
    return render_template("review_plans.html", plans=plans, counts=review_plans.stats(plans),
                           periods=review_plans.PERIODS, firewalls=sorted(names),
                           people=sorted({u["username"] for u in db().users()}))


def _save_remediation(item, form):
    """Apply the assignee / due date / status / note of a form to a tracked finding and write what changed in its
    history. Return an error text, or None."""
    due, status = _clean_due(form.get("due", item["due"] or "")), form.get("status", item["status"])
    allowed = remediation.MANUAL + (item["status"],)  # A fixed item stays fixed unless a person reopens it.
    if due is None or status not in allowed:
        return "Check the due date (YYYY-MM-DD) and the status."
    assignee = teams.normalise(db(), form.get("assignee", item["assignee"] or "").strip()[:64])
    away = ""
    if assignee != (item["assignee"] or ""):
        assignee, away = _resolve_assignee(assignee)
    note = form.get("note", item["note"] or "").strip()[:500]
    who = g.user["username"]
    labels = dict(remediation.STATUSES)
    lines = []
    if assignee != (item["assignee"] or ""):
        lines.append((f"assigned to {assignee}" + (f" ({away} is away)" if away else "")) if assignee
                     else "unassigned")
    if (due or "") != (item["due"] or ""):
        lines.append(f"due date {due}" if due else "due date removed")
    if status != item["status"]:
        lines.append(f"status: {labels[item['status']]} → {labels[status]}")
    db().update_remediation(item["id"], assignee=assignee, due=due, status=status if status != item["status"] else None,
                            note=note)
    for line in lines:
        db().add_remediation_comment(item["id"], who, line, "event")
    db().add_event(who, "remediation updated", f"{item['gateway']}: {item['check_name']}")
    if assignee and assignee != (item["assignee"] or "") and assignee.lower() != who.lower():
        db().add_event(who, "remediation assigned", f"{item['gateway']}: {item['check_name']} to {assignee}")
        _tell_assignee(item, assignee, who)
    return None


def _resolve_assignee(assignee):
    """(assignee, away): a team name becomes "team:NAME"; somebody who is away is replaced by their delegate
    (`away` is then the name of the absent person, else "")."""
    assignee = teams.normalise(db(), assignee)
    delegate = preferences.delegate_of(db(), assignee)
    if delegate and delegate.lower() != assignee.lower():
        return delegate, assignee
    return assignee, ""


def _tell_assignee(item, assignee, who):
    """A notice for the new assignee (every member of a team), if it is a user who may see the firewall."""
    from pyfrc2g_web.services import notices

    for name in teams.members(db(), assignee):
        user = next((u for u in db().users() if u["username"].lower() == name.lower()), None)
        if user and item["gateway"] in firewall_access.visible_names(db(), user):
            notices.notify(db(), user["username"], "assigned",
                           f"{who} assigned you {item['check_name']} on {item['gateway']}",
                           url_for("main.remediation_item", item_id=item["id"]), who, item["gateway"])


def _bulk_remediation(visible):
    """Apply one change (assignee, due date, status) to the tracked findings ticked in the list."""
    form, who = request.form, g.user["username"]
    ids = {int(i) for i in form.getlist("ids") if i.isdigit()}
    changes = {}
    if form.get("take") == "1":
        changes["assignee"] = who
    elif form.get("assignee", "").strip():
        changes["assignee"] = form["assignee"].strip()[:64]
    if form.get("due", "").strip():
        changes["due"] = form["due"].strip()
    if form.get("status", ""):
        changes["status"] = form["status"]
    if not ids:
        flash("Tick at least one finding.", "error")
    elif not changes:
        flash("Choose what to change: assignee, due date or status.", "error")
    else:
        done, failed = 0, 0
        for item_id in ids:
            item = db().remediation(item_id)
            if item is None or item["gateway"] not in visible:
                continue
            if _save_remediation(item, changes) is None:
                done += 1
            else:
                failed += 1
        db().add_event(who, "remediation bulk update", f"{done} finding(s): " + ", ".join(sorted(changes)))
        flash(f"{done} finding(s) updated." + (f" {failed} could not be changed (check the date and the status)."
                                                if failed else ""), "ok" if done else "error")
    return redirect(url_for("main.remediation_list", **{k: v for k, v in request.args.items()}))


@bp.route("/remediation/<int:item_id>", methods=["GET", "POST"])
@login_required
def remediation_item(item_id):
    """One tracked finding: who has it, the discussion, and what changed."""
    item = db().remediation(item_id)
    if item is None or item["gateway"] not in firewall_access.visible_names(db()):
        abort(404)
    if request.method == "POST":
        action = request.form.get("action", "")
        who = g.user["username"]
        if action == "comment":
            if not (security.can("analyse") or security.can("audit")):
                abort(403)
            body = request.form.get("body", "").strip()[:2000]
            if not body:
                flash("Write a comment first.", "error")
            else:
                from pyfrc2g_web.services import notices

                db().add_remediation_comment(item["id"], who, body)
                db().add_event(who, "remediation comment", f"{item['gateway']}: {item['check_name']}")
                for name in notices.mentioned(db(), body, item["gateway"], who):
                    notices.notify(db(), name, "mention", f"{who} mentioned you on {item['check_name']} "
                                   f"({item['gateway']}): {body[:120]}",
                                   url_for("main.remediation_item", item_id=item["id"]), who)
                flash("Comment added.", "ok")
        elif action in ("take", "update"):
            if not security.can("analyse"):
                abort(403)
            error = _save_remediation(item, {"assignee": who} if action == "take" else request.form)
            flash(error or ("Assigned to you." if action == "take" else "Saved."), "error" if error else "ok")
        else:
            abort(400)
        return redirect(url_for("main.remediation_item", item_id=item["id"]))
    item["overdue"], item["age"] = remediation.is_overdue(item), remediation.days_open(item)
    return render_template("remediation_item.html", i=item, comments=db().remediation_comments(item["id"]),
                           statuses=remediation.STATUSES, manual=remediation.MANUAL,
                           people=sorted({u["username"] for u in db().users() if not u.get("disabled")}))


@bp.route("/remediation", methods=["GET", "POST"])
@login_required
def remediation_list():
    """The findings that are being fixed: who, until when, and whether the analyses confirm the fix."""
    visible = firewall_access.visible_names(db())
    if request.method == "POST":
        if not security.can("analyse"):
            abort(403)
        if request.form.get("action") == "bulk":
            return _bulk_remediation(visible)
        item = db().remediation(request.form.get("id", type=int) or 0)
        if item is None or item["gateway"] not in visible:
            abort(404)
        error = _save_remediation(item, request.form)
        if error:
            flash(error, "error")
        else:
            flash("Saved.", "ok")
        return redirect(url_for("main.remediation_list", **{k: v for k, v in request.args.items()}))
    items = [i for i in db().remediations() if i["gateway"] in visible]
    overall = remediation.stats(items)
    status, assignee = request.args.get("status", "active"), request.args.get("assignee", "").strip()
    firewall = request.args.get("firewall", "")
    wanted = ({x for x in teams.mine(db(), g.user["username"])} if assignee == "me"
              else {teams.normalise(db(), assignee).lower()})
    shown = [i for i in items
             if (status == "all" or (status == "active" and i["status"] in remediation.ACTIVE) or i["status"] == status)
             and (not assignee or (i["assignee"] or "").lower() in wanted)
             and (not firewall or i["gateway"] == firewall)
             and (not request.args.get("overdue") or remediation.is_overdue(i))]
    counts = db().remediation_comment_counts()
    for item in shown:
        item["overdue"], item["age"] = remediation.is_overdue(item), remediation.days_open(item)
        item["comments"] = counts.get(item["id"], 0)
    return render_template("remediation.html", items=shown, overall=overall, statuses=remediation.STATUSES,
                           manual=remediation.MANUAL, status=status, assignee=assignee, firewall=firewall,
                           firewalls=sorted({i["gateway"] for i in items}),
                           people=sorted({u["username"] for u in db().users()}
                                         | {teams.label(t) for t in db().teams()}),
                           limits=sla.report(items, db().settings()))


# ---------------------------------------------------------------------------
# Rule review, cleanup plan, flow search, compliance
# ---------------------------------------------------------------------------

def _latest_data(gateway):
    """Return the latest analysis of a firewall, with the accepted risks applied (None if never analysed)."""
    from pyfrc2g_web.services import accepted_risks as accepted

    analyses = db().analyses(gateway["id"])
    if not analyses:
        return None
    return accepted.apply(db().analysis(analyses[0]["id"])["data"], db().exceptions(), gateway["name"])


def _recert_refresh(visible):
    """Close the requests whose rule has gone, from the latest analyses."""
    from pyfrc2g_web.services import recertification

    by_name = {gw["name"]: gw for gw in firewall_access.visible_gateways(db()) if gw["name"] in visible}
    cache = {}

    def latest(name):
        if name not in cache:
            cache[name] = _latest_data(by_name[name]) if name in by_name else None
        return cache[name]

    recertification.refresh(db(), visible, latest)


@bp.route("/recertify", methods=["GET", "POST"])
@login_required
def recertify():
    """The rules whose owner is the signed-in user: still needed (keep) or to remove."""
    from pyfrc2g_web.services import notices, recertification

    visible = firewall_access.visible_names(db())
    me = g.user["username"]
    if request.method == "POST":
        decision = request.form.get("decision", "")
        ids = {int(i) for i in request.form.getlist("ids") if i.isdigit()}
        if decision not in ("keep", "remove") or not ids:
            flash("Tick at least one rule, then choose Keep or Remove.", "error")
        else:
            done = 0
            for rid in ids:
                item = db().recertification(rid)
                if item is None or item["gateway"] not in visible or item["status"] != "pending":
                    continue
                if me.lower() not in {m.lower() for m in teams.members(db(), item["owner"])} \
                        and not security.can("analyse"):
                    continue  # Only the owner, or the people who run the firewalls, decide.
                recertification.decide(db(), item, decision, me, request.form.get("comment", ""), notices,
                                       url_for("main.recertify_all"))
                done += 1
            if done:
                db().add_event(me, "recertification", f"{done} rule(s): {decision}")
            flash(f"{done} rule(s) " + ("kept: they count as reviewed today." if decision == "keep"
                                         else "marked for removal: the people who run the firewall are told."), "ok")
        return redirect(url_for(request.form.get("back") if request.form.get("back") in (
            "main.recertify", "main.recertify_all") else "main.recertify"))
    _recert_refresh(visible)
    labels_ = teams.mine(db(), me)
    mine = [i for i in db().recertifications(visible) if i["owner"].lower() in labels_]
    return render_template("recertify.html", waiting=[i for i in mine if i["status"] == "pending"],
                           done=[i for i in mine if i["status"] != "pending"][:30],
                           labels=dict(recertification.STATUSES))


@bp.route("/recertify/all", methods=["GET", "POST"])
@bp.route("/recertify/all.csv", endpoint="recertify_csv")
@login_required
def recertify_all():
    """Where the recertification stands on the firewalls the user may see; start a campaign or remind the owners."""
    import csv
    import io

    from pyfrc2g_web import csv_sanitizer
    from pyfrc2g_web.services import dashboard_export, notices, recertification

    if not (security.can("analyse") or security.can("audit")):
        abort(403)
    visible = firewall_access.visible_names(db())
    if request.method == "POST":
        if not security.can("analyse"):
            abort(403)
        link = url_for("main.recertify")
        if request.form.get("action") == "remind":
            told = recertification.remind(db(), g.user["username"], notices, link, request.form.get("owner", ""))
            flash(f"{told} person(s) reminded.", "ok")
        else:
            wanted = request.form.get("firewall", "")
            gateways = [gw for gw in firewall_access.visible_gateways(db()) if not wanted or gw["name"] == wanted]
            summary = recertification.request_campaign(db(), dashboard_export.collect(db(), gateways),
                                                       g.user["username"], notices, link)
            db().add_event(g.user["username"], "recertification requested",
                           f"{summary['created']} rule(s) on {summary['firewalls']} firewall(s)")
            note = f"{summary['created']} rule(s) to recertify on {summary['firewalls']} firewall(s)."
            if summary["nobody"]:
                note += f" {summary['nobody']} rule(s) have no owner (set one in the rule review)."
            if summary["unknown"]:
                note += " Owners that are not users (nobody is told): " + ", ".join(summary["unknown"][:5]) + "."
            flash(note, "ok" if summary["created"] else "error")
        return redirect(url_for("main.recertify_all"))
    _recert_refresh(visible)
    items = db().recertifications(visible)
    if request.endpoint == "main.recertify_csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["FIREWALL", "RULE", "OWNER", "STATUS", "REQUESTED", "REQUESTED BY", "DECIDED", "DECIDED BY",
                         "COMMENT"])
        for i in items:
            writer.writerow([csv_sanitizer.cell(v) for v in (i["gateway"], i["rule"], i["owner"], i["status"],
                                                       i["requested"], i["requested_by"], i["decided"],
                                                       i["decided_by"], i["comment"])])
        db().add_event(g.user["username"], "export", "recertification")
        return Response(out.getvalue(), mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="pyfrc2g-recertification.csv"'})
    users = {u["username"].lower() for u in db().users()}
    by_owner = {}
    for i in items:
        row = by_owner.setdefault(i["owner"], {"owner": i["owner"], "user": i["owner"].lower() in users,
                                               **{k: 0 for k, _ in recertification.STATUSES}})
        row[i["status"]] += 1
    return render_template("recertify_all.html", counts=recertification.counts(items), owners=sorted(
        by_owner.values(), key=lambda r: (-r["pending"], r["owner"].lower())),
        removals=[i for i in items if i["status"] == "remove"], pending=[i for i in items if i["status"] == "pending"],
        firewalls=sorted(visible), months=recertification.months(db().settings()), can_ask=security.can("analyse"),
        labels=dict(recertification.STATUSES))


@bp.route("/firewalls/<name>/review", methods=["GET", "POST"])
@login_required
def review_rules(name):
    """Owner, ticket and review date of the rules of a firewall."""
    from pyfrc2g_web.services import rule_ownership

    gw = _gateway_or_404(name)
    data = _latest_data(gw)
    months = int(db().settings().get("review_months") or 0)
    items = rule_ownership.rows(data, db().rule_notes(gw["name"]), months) if data else []
    if request.method == "POST":
        action = request.form.get("action", "")
        if action == "months":
            if not security.can("manage"):
                abort(403)
            value = request.form.get("review_months", type=int, default=12)
            if not 0 <= value <= 120:
                flash("Review period: 0 (no review) to 120 months.", "error")
            else:
                db().save_settings({"review_months": value})
                db().add_event(g.user["username"], "review period changed", f"{value} months")
                flash("Review period saved.", "ok")
            return redirect(url_for("main.review_rules", name=gw["name"]))
        if not security.can("analyse"):
            abort(403)
        known = {item["key"] for item in items}
        keys = [k for k in request.form.getlist("keys") if k in known]
        if not keys or action not in ("save", "review"):
            flash("Select at least one rule.", "error")
            return redirect(url_for("main.review_rules", name=gw["name"]))
        # Empty = leave unchanged; the "clear" box empties the value.
        fields = {}
        for field, size in (("owner", 64), ("ticket", 64), ("comment", 500)):
            value = request.form.get(field, "").strip()[:size]
            fields[field] = "" if request.form.get(f"clear_{field}") else (value or None)
        end = _clean_due(request.form.get("expires"))
        if end is None:
            flash("Temporary rule: the end date must be YYYY-MM-DD.", "error")
            return redirect(url_for("main.review_rules", name=gw["name"]))
        fields["expires"] = "" if request.form.get("clear_expires") else (end or None)
        db().save_rule_notes(gw["name"], keys, g.user["username"], reviewed=action == "review", **fields)
        db().add_event(g.user["username"], "rules reviewed" if action == "review" else "rule notes saved",
                       f"{gw['name']}: {len(keys)} rule(s)")
        flash(f"{len(keys)} rule(s) updated.", "ok")
        return redirect(url_for("main.review_rules", name=gw["name"], status=request.args.get("status", "")))
    status = request.args.get("status", "")
    shown = [i for i in items if not status or (i.get("temp") if status == "temporary" else i["status"] == status)]
    return render_template("review.html", gw=gw, items=shown, counts=rule_ownership.counts(items), months=months,
                           status=status, total=len(items))


@bp.route("/cleanup")
@bp.route("/cleanup.csv", endpoint="cleanup_overview_csv")
@login_required
def cleanup_overview():
    """Dead rules, duplicates and objects to tidy on every firewall the user may see, worst first."""
    from pyfrc2g_web.services import cleanup, dashboard_export

    _, gateways, sites, tags, site, tag = _filtered_gateways()
    items = dashboard_export.collect(db(), gateways)
    notes = {gw["name"]: db().rule_notes(gw["name"]) for gw in gateways}
    result = cleanup.fleet(items, notes)
    if request.endpoint == "main.cleanup_overview_csv":
        db().add_event(g.user["username"], "export", "cleanup overview")
        return Response(cleanup.fleet_csv(result), mimetype="text/csv", headers={
            "Content-Disposition": 'attachment; filename="pyfrc2g-cleanup.csv"'})
    show = request.args.get("show", "dead")
    return render_template("cleanup_overview.html", result=result, sites=sites, tags=tags, site=site, tag=tag,
                           show=show if show in ("dead", "duplicates") else "dead")


@bp.route("/firewalls/<name>/cleanup")
@bp.route("/firewalls/<name>/cleanup.csv", endpoint="cleanup_csv")
@login_required
def cleanup_plan(name):
    """Findings about rules that can be removed or tidied, with the score without them."""
    from pyfrc2g_web.services import cleanup

    gw = _gateway_or_404(name)
    data = _latest_data(gw)
    result = cleanup.plan(data, db().rule_notes(gw["name"])) if data else None
    if request.endpoint == "main.cleanup_csv":
        if result is None:
            abort(404)
        db().add_event(g.user["username"], "export", f"cleanup plan {gw['name']}")
        return Response(cleanup.to_csv(result), mimetype="text/csv", headers={
            "Content-Disposition": f'attachment; filename="{gw["name"]}-cleanup.csv"'})
    return render_template("cleanup.html", gw=gw, result=result, categories=cleanup.CATEGORIES)


@bp.route("/flows")
@login_required
def flows():
    """Can A reach B on port P? Evaluated on the stored rules of the firewalls the user may see."""
    from pyfrc2g_web.services import flow_search as flow_search

    gateways = firewall_access.visible_gateways(db())
    form = {key: request.args.get(key, "").strip() for key in ("firewall", "source", "destination", "protocol",
                                                                "port")}
    results, error = [], ""
    if form["source"] or form["destination"]:
        chosen = [gw for gw in gateways if not form["firewall"] or gw["name"] == form["firewall"]][:10]
        for gw in chosen:
            data = _latest_data(gw)
            if data is None:
                continue
            try:
                found = flow_search.search(data, form["source"], form["destination"], form["protocol"] or "any",
                                           form["port"])
            except flow_search.FlowError as e:
                error = str(e)
                break
            results.append({"gateway": gw, **found})
        if not error:
            db().add_event(g.user["username"], "flow search",
                           f"{form['source'][:60]} -> {form['destination'][:60]} {form['protocol'] or 'any'}/"
                           f"{form['port'][:30] or 'any'}")
    return render_template("flows.html", gateways=gateways, form=form, results=results, error=error,
                           protocols=flow_search.PROTOCOLS)


@bp.route("/simulate", methods=["GET", "POST"])
@login_required
def simulate_rule():
    """What if this rule was added to a firewall? The audit of the stored rules, before and after."""
    from pyfrc2g_web.services import flow_search as flow_search
    from pyfrc2g_web.services import rule_simulation, zones

    gateways = firewall_access.visible_gateways(db())
    names = ("firewall", "interface", "action", "source", "destination", "protocol", "port", "position", "comment")
    form = {key: request.args.get(key, "").strip() for key in names}
    form["action"] = form["action"] or "pass"
    gw = next((x for x in gateways if x["name"] == form["firewall"]), None)
    data = _latest_data(gw) if gw else None
    choices = rule_simulation.interfaces(data) if data else []
    result, error, batch = None, "", None
    if request.method == "POST" and data:  # A file of changes (add / delete / disable rules), before and after.
        upload = request.files.get("file")
        text = (upload.read(200_001).decode("utf-8", "replace") if upload and upload.filename
                else request.form.get("text", ""))
        try:
            batch = rule_simulation.simulate_changes(data, db().settings(), rule_simulation.parse_changes(text),
                                              zones.gateway_levels(db(), gw))
        except (rule_simulation.SimulationError, flow_search.FlowError) as e:
            error = str(e)
        else:
            db().add_event(g.user["username"], "changes simulated",
                           f"{gw['name']}: {len(batch['steps'])} change(s), score {batch['score_before']} -> "
                           f"{batch['score_after']}")
    if request.args.get("run") and data:
        position = int(form["position"]) if form["position"].isascii() and form["position"].isdigit() else None
        try:
            result = rule_simulation.run(data, db().settings(), form["interface"], form, position,
                                  zones.gateway_levels(db(), gw))
        except (rule_simulation.SimulationError, flow_search.FlowError) as e:
            error = str(e)
        else:
            db().add_event(g.user["username"], "rule simulated",
                           f"{gw['name']}: {form['action']} {form['source'][:40]} -> {form['destination'][:40]}")
    return render_template("simulate.html", gateways=gateways, form=form, gw=gw, choices=choices, result=result,
                           batch=batch, error=error, protocols=flow_search.PROTOCOLS)


@bp.route("/owners")
@bp.route("/owners.csv", endpoint="owners_csv")
@login_required
def owners_view():
    """Who is responsible for what: firewalls, rules, findings being fixed and accepted risks, per owner."""
    from pyfrc2g_web.services import owners

    _, gateways, sites, tags, site, tag = _filtered_gateways()
    rows = owners.collect(db(), gateways, expiring_days=current_app.config.get("RISK_REMINDER_DAYS", 14))
    if request.endpoint == "main.owners_csv":
        db().add_event(g.user["username"], "export", "owners csv")
        return Response(owners.to_csv(rows), mimetype="text/csv",
                        headers={"Content-Disposition": 'attachment; filename="pyfrc2g-owners.csv"'})
    return render_template("owners.html", rows=rows, sites=sites, tags=tags, site=site, tag=tag,
                           no_owner=owners.NO_OWNER, months=int(db().settings().get("review_months") or 0))


def _compliance_items():
    """(filtered gateways, export items with their latest analysis, site, tag) of the compliance views."""
    from pyfrc2g_web.services import dashboard_export

    _, gateways, sites, tags, site, tag = _filtered_gateways()
    return dashboard_export.collect(db(), gateways), sites, tags, site, tag


@bp.route("/compliance")
@bp.route("/compliance.csv", endpoint="compliance_csv")
@bp.route("/compliance.pdf", endpoint="compliance_pdf")
@login_required
def compliance():
    """
    Compliance with the frameworks, from the latest analysis of the firewalls the user may see: the page, the CSV and
    the PDF report of one framework (?framework=NAME).
    """
    from datetime import date

    from pyfrc2g_web.services import compliance as comp

    comp.migrate_legacy(db())
    comp.maybe_snapshot(db())
    items, sites, tags, site, tag = _compliance_items()
    catalogue = comp.catalogue(db().settings())
    pdf = request.endpoint == "main.compliance_pdf"
    results = comp.evaluate_all(items, catalogue, db().attestations(), evidence=pdf)
    if request.endpoint == "main.compliance_csv":
        db().add_event(g.user["username"], "export", "compliance csv")
        return Response(comp.to_csv(results), mimetype="text/csv", headers={
            "Content-Disposition": 'attachment; filename="pyfrc2g-compliance.csv"'})
    if pdf:
        result = next((r for r in results if r["name"] == request.args.get("framework")), None)
        if result is None:
            abort(404)
        label = " · ".join(part for part in (f"site {site}" if site else "", f"tag {tag}" if tag else "") if part)
        history = db().compliance_history(site).get(result["name"], [])
        db().add_event(g.user["username"], "export", f"compliance report {result['name']}")
        from pyfrc2g_web.services import branding

        response = Response(comp.to_pdf(result, history, label or "all firewalls", branding.get(db().settings())),
                            mimetype="application/pdf")
        response.headers["Content-Disposition"] = (
            f'attachment; filename="pyfrc2g-compliance-{date.today():%Y%m%d}.pdf"')
        return response
    return render_template("compliance.html", results=results, analysed=sum(1 for i in items if i["data"]),
                           sites=sites, tags=tags, site=site, tag=tag, history=db().compliance_history(site),
                           can_attest=security.can("analyse") and not firewall_access.is_restricted(),
                           today=date.today().isoformat())


@bp.route("/compliance/attest", methods=["POST"])
@permission_required("analyse")
def compliance_attest():
    """Attest a manual control: met or not met, until a date, with a comment (or clear the attestation)."""
    import re
    from datetime import date

    from pyfrc2g_web.services import compliance as comp

    if firewall_access.is_restricted():
        abort(403)  # An attestation is about the whole framework, not the firewalls of a scope.
    framework = comp.find(db().settings(), request.form.get("framework", ""))
    control = next((c for c in (framework or {}).get("controls", []) if c["id"] == request.form.get("control")
                    and c["manual"]), None)
    if control is None:
        abort(404)
    status = request.form.get("status", "")
    until = request.form.get("valid_until", "").strip()
    comment = request.form.get("comment", "").strip()[:500]
    if status == "clear":
        db().delete_attestations(framework["name"], control["id"])
        db().add_event(g.user["username"], "control attestation cleared", f"{framework['name']} {control['id']}")
        flash("Attestation cleared.", "ok")
    elif status not in ("met", "not_met"):
        flash("Choose met or not met.", "error")
    elif until and (not re.match(r"^\d{4}-\d{2}-\d{2}$", until) or until < date.today().isoformat()):
        flash("Valid until: a future date (YYYY-MM-DD), or empty.", "error")
    else:
        db().set_attestation(framework["name"], control["id"], status, g.user["username"], until, comment)
        db().add_event(g.user["username"], "control attested",
                       f"{framework['name']} {control['id']}: {status}" + (f" until {until}" if until else ""))
        flash(f"Control {control['id']} attested: {'met' if status == 'met' else 'not met'}.", "ok")
    return redirect(url_for("main.compliance") + "#" + framework["name"].replace(" ", "-"))


# --- Management of the frameworks (administrators) ---------------------------------------------

def _framework_choices():
    """Sites, tags, environments and firewall names to suggest in the scope of a framework."""
    gateways = firewall_access.labelled_gateways(db())
    return {"sites": sorted({gw["site"] for gw in gateways if gw["site"]}),
            "tags": sorted({t for gw in gateways for t in gw["tags"]}),
            "environments": sorted({gw["environment"] for gw in gateways if gw["environment"]}),
            "firewalls": sorted(gw["name"] for gw in gateways)}


@bp.route("/compliance/frameworks")
@admin_required
def compliance_frameworks():
    """The frameworks: built-in, packs and your own; import, duplicate, export, switch off, scope."""
    from pyfrc2g_web.services import compliance as comp

    comp.migrate_legacy(db())
    db().set_meta("onboarding:frameworks", "1")  # Looked at: that step of the getting-started list is done.
    return render_template("compliance_frameworks.html", frameworks=comp.catalogue(db().settings()),
                           describe=comp.describe_scope, pack_dir="web/pyfrc2g_web/frameworks")


def _framework_from_form(form, name):
    """The framework of the edit form (controls in rows c<i>_id, c<i>_title, ...); raises FrameworkError."""
    from pyfrc2g_web.services import compliance as comp

    controls = []
    for i in range(min(form.get("rows", type=int, default=0), 120)):
        control_id, title = form.get(f"c{i}_id", "").strip(), form.get(f"c{i}_title", "").strip()
        if not control_id and not title:
            continue
        checks = form.getlist(f"c{i}_checks") + [c for c in form.get(f"c{i}_extra", "").split(",") if c.strip()]
        controls.append({"id": control_id, "title": title, "manual": form.get(f"c{i}_kind") == "manual",
                         "checks": checks, "description": form.get(f"c{i}_desc", "")})
    return comp.normalise({"framework": name, "description": form.get("description", ""), "controls": controls,
                           "scope": {key: form.get(f"scope_{key}", "") for key in comp.SCOPE_KEYS}})


@bp.route("/compliance/frameworks/edit", methods=["GET", "POST"])
@admin_required
def compliance_framework_edit():
    """Create or edit a framework of your own (name fixed once created); the scope of any framework."""
    from pyfrc2g_web.services import compliance as comp
    from pyfrc2g_web.services import frameworks as legacy

    name = request.args.get("name", "").strip()  # The framework being edited; a new one is named in the form.
    existing = comp.find(db().settings(), name) if name else None
    if name and existing is None:
        abort(404)
    editable = existing is None or existing["source"] == "custom"
    framework = existing or {"name": "", "description": "", "source": "custom", "scope": comp._scope(None),
                             "controls": [], "enabled": True}
    if request.method == "POST":
        try:
            if editable:
                framework = _framework_from_form(request.form, name or request.form.get("name", ""))
                if not existing and comp.find(db().settings(), framework["name"]):
                    raise legacy.FrameworkError(f"The framework {framework['name']!r} already exists.")
                comp.save_custom(db(), framework)
                db().add_event(g.user["username"], "framework saved", framework["name"])
            else:
                scope = comp._scope({key: request.form.get(f"scope_{key}", "") for key in comp.SCOPE_KEYS})
                comp.set_scope(db(), name, scope)
                db().add_event(g.user["username"], "framework scope changed", name)
        except legacy.FrameworkError as e:
            flash(str(e), "error")
            framework = dict(framework, source="custom") if editable else framework
        else:
            flash("Framework saved." if editable else "Scope saved.", "ok")
            return redirect(url_for("main.compliance_frameworks"))
    rows = len(framework["controls"]) + 3
    return render_template("compliance_framework_edit.html", fw=framework, editable=editable, rows=rows,
                           is_new=existing is None, known_checks=legacy.CHECK_HELP, choices=_framework_choices())


@bp.route("/compliance/frameworks/duplicate", methods=["POST"])
@admin_required
def compliance_framework_duplicate():
    from pyfrc2g_web.services import compliance as comp

    source = comp.find(db().settings(), request.form.get("name", ""))
    if source is None:
        abort(404)
    copy = dict(source, name=comp.unique_name(db().settings(), source["name"]), source="custom")
    try:
        comp.save_custom(db(), copy, source["scope"])
    except comp.FrameworkError as e:
        flash(str(e), "error")
        return redirect(url_for("main.compliance_frameworks"))
    db().add_event(g.user["username"], "framework duplicated", f"{source['name']} -> {copy['name']}")
    flash(f"Copy created: {copy['name']}. Edit it to adapt the controls.", "ok")
    return redirect(url_for("main.compliance_framework_edit", name=copy["name"]))


@bp.route("/compliance/frameworks/delete", methods=["POST"])
@admin_required
def compliance_framework_delete():
    from pyfrc2g_web.services import compliance as comp

    framework = comp.find(db().settings(), request.form.get("name", ""))
    if framework is None or framework["source"] != "custom":
        abort(404)  # Only the frameworks of your own can be deleted.
    comp.delete_custom(db(), framework["name"])
    db().add_event(g.user["username"], "framework deleted", framework["name"])
    flash(f"{framework['name']} deleted, with its attestations and history.", "ok")
    return redirect(url_for("main.compliance_frameworks"))


@bp.route("/compliance/frameworks/toggle", methods=["POST"])
@admin_required
def compliance_framework_toggle():
    from pyfrc2g_web.services import compliance as comp

    framework = comp.find(db().settings(), request.form.get("name", ""))
    if framework is None:
        abort(404)
    comp.set_enabled(db(), framework["name"], not framework["enabled"])
    db().add_event(g.user["username"], "framework switched " + ("off" if framework["enabled"] else "on"),
                   framework["name"])
    return redirect(url_for("main.compliance_frameworks"))


@bp.route("/compliance/frameworks/export")
@admin_required
def compliance_framework_export():
    import re

    from pyfrc2g_web.services import compliance as comp

    framework = comp.find(db().settings(), request.args.get("name", ""))
    if framework is None:
        abort(404)
    db().add_event(g.user["username"], "export", f"framework {framework['name']}")
    slug = re.sub(r"[^A-Za-z0-9]+", "-", framework["name"]).strip("-").lower() or "framework"
    return Response(comp.to_yaml(framework), mimetype="text/plain", headers={
        "Content-Disposition": f'attachment; filename="framework-{slug}.yml"'})


@bp.route("/compliance/frameworks/import", methods=["POST"])
@admin_required
def compliance_framework_import():
    """Import a framework file (YAML or JSON), uploaded or pasted."""
    from pyfrc2g_web.services import compliance as comp

    upload = request.files.get("file")
    text = upload.read(comp.MAX_FILE_BYTES + 1).decode("utf-8", "replace") if upload and upload.filename \
        else request.form.get("text", "")
    if not text.strip():
        flash("Choose a file or paste the framework.", "error")
        return redirect(url_for("main.compliance_frameworks"))
    try:
        framework = comp.parse_pack(text)
        taken = comp.find(db().settings(), framework["name"])
        if taken and (taken["source"] != "custom" or request.form.get("replace") != "1"):
            raise comp.FrameworkError(
                f"The framework {framework['name']!r} already exists"
                + (" (tick 'replace' to overwrite your own)." if taken["source"] == "custom" else "."))
        comp.save_custom(db(), framework)
    except comp.FrameworkError as e:
        flash(str(e), "error")
    else:
        db().add_event(g.user["username"], "framework imported", framework["name"])
        flash(f"{framework['name']} imported ({len(framework['controls'])} controls).", "ok")
    return redirect(url_for("main.compliance_frameworks"))


# ---------------------------------------------------------------------------
# Documentation (HOW_IT_WORKS.md of the repository, copied to docs/)
# ---------------------------------------------------------------------------

def _render_doc():
    """(html, table of contents) of docs/how-it-works.md. Relative links (repository files) become code."""
    import os
    import re

    import markdown

    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "docs", "how-it-works.md")
    with open(path, encoding="utf-8") as f:
        text = f.read()
    md = markdown.Markdown(extensions=["tables", "fenced_code", "toc"], extension_configs={"toc": {"toc_depth": "2"}})
    html = md.convert(text)
    html = re.sub(r'<a href="(?!https?://|#)[^"]*">(.*?)</a>', r"\1", html)
    html = html.replace("<table>", '<div class="table-wrap"><table>').replace("</table>", "</table></div>")
    toc = [{"id": t["id"], "name": t["name"]} for top in md.toc_tokens for t in top["children"]]
    return html, toc


@bp.route("/help")
@login_required
def help_page():
    html, toc = _render_doc()
    return render_template("help.html", doc=html, toc=toc)


@bp.route("/runs")
@login_required
def runs():
    return render_template("runs.html", runs=_visible_runs(200))


@bp.route("/runs/<int:run_id>")
@login_required
def run(run_id):
    """Progress and log of a run."""
    item = db().run(run_id)
    if item is None:
        abort(404)
    if not firewall_access.run_visible(db(), item):
        abort(404)
    return render_template("run.html", run=item, active=item["status"] in ("queued", "running"))


# ---------------------------------------------------------------------------
# Account
# ---------------------------------------------------------------------------

def _account_page(**extra):
    """Render the account page (password, two-factor authentication, API tokens)."""
    from pyfrc2g_web import mfa
    from pyfrc2g_web.oidc import is_sso_user

    state = db().mfa(g.user["id"])
    context = {"prefs": preferences.get(db(), g.user["id"]),
               "mail_on": bool(getattr(db(), "notifier", None) and db().notifier.cfg["smtp"]),
               "colleagues": sorted(u["username"] for u in db().users()
                                    if not u.get("disabled") and u["id"] != g.user["id"]),
               "sso": is_sso_user(g.user), "scope_text": firewall_access.describe(firewall_access.user_scope()),
               "tokens": db().api_tokens(g.user["id"]), "expiries": api.EXPIRY_CHOICES, "new_token": None,
               "mfa_enabled": state["enabled"], "mfa_algo": state["algo"], "mfa_left": len(state["recovery"]),
               "mfa_required": mfa.required_for(g.user), "mfa_setup": None, "recovery_codes": None}
    context.update(extra)
    response = Response(render_template("account.html", **context))
    if extra:  # A secret, recovery codes or a token is shown: never cache it.
        response.headers["Cache-Control"] = "no-store"
    return response


@bp.route("/account", methods=["GET", "POST"])
@login_required
def account():
    """Change the own password (local accounts only); also two-factor authentication and API tokens."""
    from pyfrc2g_web.oidc import is_sso_user

    sso = is_sso_user(g.user)  # Managed by the identity provider: no local password.
    if request.method == "POST" and not sso:
        current = request.form.get("current", "")
        new = request.form.get("new", "")
        if not security.check_password(g.user, current):
            flash("Current password is wrong.", "error")
        elif new != request.form.get("confirm", ""):
            flash("The new passwords do not match.", "error")
        elif security.password_problem(new):
            flash(security.password_problem(new), "error")
        elif new == current:
            flash("The new password must differ from the current one.", "error")
        else:
            db().update_user(g.user["id"], password_hash=security.hash_password(new))
            db().delete_user_api_tokens(g.user["id"])  # A token created with a stolen session must not survive.
            db().add_event(g.user["username"], "password changed")
            security.login_user(db().user(user_id=g.user["id"]))  # Keep this session valid.
            flash("Password changed. Other sessions were signed out.", "ok")
            return redirect(url_for("main.account"))
    return _account_page()


@bp.route("/account/preferences", methods=["POST"])
@login_required
def account_prefs():
    """E-mail address for the notices and the absence (with its delegate)."""
    from pyfrc2g_web.services import notify

    form = request.form
    try:
        cfg = db().notifier.cfg if getattr(db(), "notifier", None) else None
        email = preferences.parse_email(form.get("email"), notify.parse_recipients, cfg)
        absence = preferences.parse_absence(form.get("absence_from"), form.get("absence_to"), form.get("delegate"),
                                      [u["username"] for u in db().users() if not u.get("disabled")],
                                      g.user["username"])
        if form.get("notify_email") == "1" and not email:
            raise preferences.PrefsError("Give an e-mail address to receive the notices by e-mail.")
    except preferences.PrefsError as e:
        flash(str(e), "error")
        return redirect(url_for("main.account"))
    preferences.save(db(), g.user["id"], email, form.get("notify_email") == "1", absence)
    db().add_event(g.user["username"], "preferences changed", "absence set" if absence else "")
    moved = preferences.apply_delegation(db()) if absence else 0
    flash("Saved." + (f" {moved} finding(s) handed to {absence['delegate']}." if moved else ""), "ok")
    return redirect(url_for("main.account"))


def _second_factor_ok(code):
    """Check a TOTP or recovery code of the signed-in user (throttled). Consumes what it accepts."""
    from pyfrc2g_web import mfa

    user, throttle = g.user, current_app.throttle
    keys = (f"mfa:{user['id']}",)
    if throttle.blocked(*keys):
        return False
    state = db().mfa(user["id"])
    step = mfa.verify(state["secret"], code, state["last"], algorithm=state["algo"]) if state["secret"] else None
    if step is not None and db().use_totp_step(user["id"], step):
        throttle.reset(*keys)
        return True
    recovery = mfa.match_recovery(code, state["recovery"]) if state["enabled"] else None
    if recovery:
        db().set_recovery(user["id"], [h for h in state["recovery"] if h != recovery])
        db().add_event(user["username"], "recovery code used", "to confirm a security change")
        throttle.reset(*keys)
        return True
    throttle.fail(*keys)
    return False


def _sha1_hint(secret, code):
    """Why a code was refused at enrolment, when the app computes SHA-1 whatever the QR code says."""
    from pyfrc2g_web import mfa

    if mfa.is_sha1_code(secret, code):
        return (" This code is a SHA-1 code: your app ignores the algorithm of the QR code and SHA-1 is no longer "
                "accepted. Use another authenticator app (Aegis, FreeOTP, Bitwarden...), or ask an administrator.")
    return ""


@bp.route("/account/mfa", methods=["POST"])
@login_required
def account_mfa():
    """Set up, confirm, regenerate the recovery codes of, or turn off the two-factor authentication."""
    from pyfrc2g_web import mfa
    from pyfrc2g_web.oidc import is_sso_user

    if is_sso_user(g.user):
        abort(403)  # The identity provider is in charge of the second factor.
    action, code = request.form.get("action", ""), request.form.get("code", "")
    state = db().mfa(g.user["id"])
    if action == "begin" and not state["enabled"]:
        secret = mfa.new_secret()
        db().begin_totp(g.user["id"], secret)
        link = mfa.uri(secret, g.user["username"])
        return _account_page(mfa_setup={"secret": mfa.spaced(secret), "uri": link, "svg": mfa.qr_svg(link)})
    if action == "confirm" and not state["enabled"] and state["secret"]:
        step, algorithm = mfa.detect(state["secret"], code)
        if step is None:
            link = mfa.uri(state["secret"], g.user["username"])
            flash("That code is not right: check the clock of your phone and try again."
                  + _sha1_hint(state["secret"], code), "error")
            return _account_page(mfa_setup={"secret": mfa.spaced(state["secret"]), "uri": link,
                                            "svg": mfa.qr_svg(link)})
        codes = mfa.new_recovery_codes()
        db().enable_totp(g.user["id"], step, [mfa.hash_code(c) for c in codes], algorithm)
        db().add_event(g.user["username"], "mfa enabled", algorithm)
        flash("Two-factor authentication is on.", "ok")
        return _account_page(recovery_codes=codes)
    if action == "upgrade_begin" and state["enabled"]:
        if not security.check_password(g.user, request.form.get("current", "")) or not _second_factor_ok(code):
            flash("Password or code is wrong.", "error")
            return redirect(url_for("main.account"))
        secret = mfa.new_secret()
        db().begin_upgrade(g.user["id"], secret)
        link = mfa.uri(secret, g.user["username"])
        return _account_page(mfa_setup={"secret": mfa.spaced(secret), "uri": link, "svg": mfa.qr_svg(link),
                                        "upgrade": True})
    if action == "upgrade_confirm" and state["enabled"] and state["pending"]:
        step, algorithm = mfa.detect(state["pending"], code)
        if step is None:
            link = mfa.uri(state["pending"], g.user["username"])
            flash("That code is not right: check the clock of your phone and try again."
                  + _sha1_hint(state["pending"], code), "error")
            return _account_page(mfa_setup={"secret": mfa.spaced(state["pending"]), "uri": link,
                                            "svg": mfa.qr_svg(link), "upgrade": True})
        db().finish_upgrade(g.user["id"], state["pending"], algorithm, step)
        db().add_event(g.user["username"], "mfa algorithm changed", f"{state['algo']} -> {algorithm}")
        flash("Your codes now use SHA-256.", "ok")
        return redirect(url_for("main.account"))
    if action in ("regenerate", "disable") and state["enabled"]:
        if not security.check_password(g.user, request.form.get("current", "")) or not _second_factor_ok(code):
            flash("Password or code is wrong.", "error")
        elif action == "disable":
            if mfa.required_for(g.user):
                flash("Two-factor authentication is required by the policy of this server.", "error")
            else:
                db().disable_totp(g.user["id"])
                db().add_event(g.user["username"], "mfa disabled")
                flash("Two-factor authentication is off.", "ok")
        else:
            codes = mfa.new_recovery_codes()
            db().set_recovery(g.user["id"], [mfa.hash_code(c) for c in codes])
            db().add_event(g.user["username"], "mfa recovery codes regenerated")
            return _account_page(recovery_codes=codes)
    elif action == "cancel" and not state["enabled"]:
        db().disable_totp(g.user["id"])  # Drops an unconfirmed secret.
    elif action == "cancel":
        db().cancel_upgrade(g.user["id"])  # Drops an unconfirmed switch of algorithm.
    return redirect(url_for("main.account"))


@bp.route("/account/tokens", methods=["POST"])
@login_required
def account_tokens():
    """Create or revoke one of the own API tokens (the new token is shown once, on this response)."""
    from datetime import date, timedelta

    from pyfrc2g_web.oidc import is_sso_user

    action = request.form.get("action", "")
    if action == "revoke":
        if db().delete_api_token(request.form.get("token_id", type=int), g.user["id"]):
            db().add_event(g.user["username"], "api token revoked", request.form.get("name", "")[:64])
            flash("Token revoked.", "ok")
        return redirect(url_for("main.account"))
    name = request.form.get("name", "").strip()[:64]
    days = request.form.get("expires", "90")
    if is_sso_user(g.user) and days == "0":
        days = "365"  # No token without end for an account that the identity provider can revoke.
    if action != "create" or not name or days not in dict(api.EXPIRY_CHOICES):
        flash("Give the token a name and an expiry.", "error")
        return redirect(url_for("main.account"))
    if len(db().api_tokens(g.user["id"])) >= api.MAX_TOKENS_PER_USER:
        flash(f"At most {api.MAX_TOKENS_PER_USER} tokens: revoke one first.", "error")
        return redirect(url_for("main.account"))
    token, token_hash, prefix = api.new_token()
    expires = (date.today() + timedelta(days=int(days))).isoformat() if days != "0" else None
    db().add_api_token(g.user["id"], name, token_hash, prefix, expires)
    db().add_event(g.user["username"], "api token created", f"{name} (expires {expires or 'never'})")
    return _account_page(new_token=token)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------

def register_error_handlers(app):
    """Render error.html for the common HTTP errors."""
    messages = {400: "Bad request", 403: "Access denied", 404: "Page not found",
                413: "File too large", 500: "Internal error"}

    def handler(error):
        code = getattr(error, "code", 500) or 500
        if code == 500:
            logging.exception("web: internal error")
        description = getattr(error, "description", "") if code != 500 else ""
        return render_template("error.html", code=code, title=messages.get(code, "Error"),
                               description=description), code

    for code in messages:
        app.register_error_handler(code, handler)


# ---------------------------------------------------------------------------
# Saved views and previews
# ---------------------------------------------------------------------------

VIEW_PAGES = frozenset({"main.remediation_list", "main.change_review", "main.cleanup_overview", "main.recertify_all",
                        "main.trends", "main.compare", "main.runs"})


@bp.app_template_global("saved_views")
def saved_views_for(endpoint):
    """The views the signed-in user may use on a page: their own and the shared ones, with their address."""
    if not getattr(g, "user", None) or endpoint not in VIEW_PAGES:
        return []
    out = []
    for view in db().saved_views(g.user["id"], endpoint):
        view["url"] = url_for("main.open_view", view_id=view["id"])
        view["mine"] = view["user_id"] == g.user["id"]
        out.append(view)
    return out


@bp.route("/views", methods=["POST"])
@login_required
def save_view():
    """Keep the filters of the current page under a name (private, or shared with everybody)."""
    endpoint = request.form.get("endpoint", "")
    name = " ".join(request.form.get("name", "").split())[:60]
    query = request.form.get("query", "")[:500]
    shared = request.form.get("shared") == "1" and security.can("analyse")
    if endpoint not in VIEW_PAGES or not name:
        flash("Give the view a name.", "error")
        return redirect(security.safe_referrer(url_for("main.dashboard")))
    from urllib.parse import parse_qsl, urlencode

    clean_query = urlencode([(k, v[:100]) for k, v in parse_qsl(query, keep_blank_values=False)[:20]])
    db().add_saved_view(g.user["id"], endpoint, name, clean_query, shared)
    flash(f"View \"{name}\" saved.", "ok")
    return redirect(url_for(endpoint) + ("?" + clean_query if clean_query else ""))


@bp.route("/views/<int:view_id>")
@login_required
def open_view(view_id):
    """The permanent link of a saved view: it opens the page with its filters (the view must be yours or shared)."""
    view = db().saved_view(view_id)
    if view is None or view["endpoint"] not in VIEW_PAGES or not (view["user_id"] == g.user["id"] or view["shared"]):
        abort(404)
    return redirect(url_for(view["endpoint"]) + ("?" + view["query"] if view["query"] else ""))


@bp.route("/views/<int:view_id>/delete", methods=["POST"])
@login_required
def delete_view(view_id):
    view = db().saved_view(view_id)
    if view is None or not (view["user_id"] == g.user["id"] or security.can("manage")):
        abort(404)
    db().delete_saved_view(view_id)
    flash("View deleted.", "ok")
    return redirect(security.safe_referrer(url_for("main.dashboard")))


@bp.route("/remediation/<int:item_id>/preview")
@login_required
def remediation_preview(item_id):
    """A tracked finding as a fragment for the side panel of the list: no need to leave the list to read it."""
    item = db().remediation(item_id)
    if item is None or item["gateway"] not in firewall_access.visible_names(db()):
        abort(404)
    item["overdue"], item["age"] = remediation.is_overdue(item), remediation.days_open(item)
    comments = db().remediation_comments(item_id)
    return render_template("remediation_preview.html", i=item, comments=comments[-4:],
                           labels=dict(remediation.STATUSES))
