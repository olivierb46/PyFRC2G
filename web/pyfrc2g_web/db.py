"""
SQLite storage of the web application. Columns ending with "_enc" are encrypted with the
application key (see crypto.py); the others hold non-sensitive metadata (names, dates,
scores) used for listing and sorting.
"""

import contextlib
import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime

from pyfrc2g_web.crypto import Cipher

SCHEMA_VERSION = 1
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT, value_enc BLOB);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL,
    role TEXT NOT NULL, created TEXT, last_login TEXT);  -- roles are validated by the application
CREATE TABLE IF NOT EXISTS firewalls (
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, type TEXT NOT NULL, enabled INTEGER NOT NULL,
    config_enc BLOB NOT NULL, created TEXT, updated TEXT);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value_enc BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS uploads (
    id INTEGER PRIMARY KEY, created TEXT, user_id INTEGER, format TEXT, size INTEGER,
    filename_enc BLOB, content_enc BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS gateways (
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT, firewall_id INTEGER,
    upload_id INTEGER, gateway_type TEXT, updated TEXT, score INTEGER, level TEXT,
    rules INTEGER, findings INTEGER, critical INTEGER, state_enc BLOB);
CREATE TABLE IF NOT EXISTS runs (
    id INTEGER PRIMARY KEY, kind TEXT, label TEXT, status TEXT, user_id INTEGER, queued TEXT,
    started TEXT, finished TEXT, exit_code INTEGER, gateways TEXT, log_enc BLOB);
CREATE TABLE IF NOT EXISTS analyses (
    id INTEGER PRIMARY KEY, gateway_id INTEGER NOT NULL REFERENCES gateways(id) ON DELETE CASCADE,
    run_id INTEGER, created TEXT, score INTEGER, level TEXT, fingerprint TEXT, data_enc BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS artifacts (
    id INTEGER PRIMARY KEY, analysis_id INTEGER NOT NULL REFERENCES analyses(id) ON DELETE CASCADE,
    name TEXT NOT NULL, mime TEXT, size INTEGER, content_enc BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS artifacts_analysis ON artifacts(analysis_id, name);
CREATE INDEX IF NOT EXISTS analyses_gateway ON analyses(gateway_id, created);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY, time TEXT, username TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS ciso_uploads (
    id INTEGER PRIMARY KEY, analysis_id INTEGER, gateway TEXT, time TEXT, evidence_id TEXT,
    ok INTEGER, username TEXT, message_enc BLOB);
CREATE TABLE IF NOT EXISTS exceptions (
    id INTEGER PRIMARY KEY, gateway TEXT, check_name TEXT NOT NULL, rule_key TEXT, reason_enc BLOB,
    owner TEXT, expires TEXT, created TEXT, username TEXT);
CREATE INDEX IF NOT EXISTS ciso_uploads_gateway ON ciso_uploads(gateway, id);
-- Append-only trail of the decisions on accepted risks (kept after an exception is removed).
CREATE TABLE IF NOT EXISTS exception_history (
    id INTEGER PRIMARY KEY, exception_id INTEGER, time TEXT, action TEXT, username TEXT, check_name TEXT,
    gateway TEXT, rule_key TEXT, owner TEXT, expires TEXT, reason_enc BLOB, detail TEXT);
-- Rule changes found by an analysis, waiting for somebody to validate or reject them.
CREATE TABLE IF NOT EXISTS change_reviews (
    id INTEGER PRIMARY KEY, gateway TEXT NOT NULL, analysis_id INTEGER, change TEXT NOT NULL, rule_key TEXT,
    rule_order TEXT, summary_enc BLOB, detail_enc BLOB, status TEXT NOT NULL DEFAULT 'pending', created TEXT,
    decided_by TEXT, decided TEXT, ticket TEXT, comment_enc BLOB,
    UNIQUE (gateway, analysis_id, change, rule_key));
CREATE INDEX IF NOT EXISTS change_reviews_status ON change_reviews(status, gateway);
-- Manual compliance controls: somebody attests that the control is met (or not) until a date.
CREATE TABLE IF NOT EXISTS compliance_attestations (
    id INTEGER PRIMARY KEY, framework TEXT NOT NULL, control_id TEXT NOT NULL, status TEXT NOT NULL,
    username TEXT, attested TEXT, valid_until TEXT, comment_enc BLOB, UNIQUE (framework, control_id));
-- Score of each framework over time (one line per day, framework and site; site '' = every firewall).
CREATE TABLE IF NOT EXISTS compliance_history (
    day TEXT NOT NULL, framework TEXT NOT NULL, site TEXT NOT NULL DEFAULT '', score INTEGER, assessed INTEGER,
    firewalls INTEGER, PRIMARY KEY (day, framework, site));
-- What a rule has been through: when each rule appeared, changed or went away (kept after the analyses are pruned).
CREATE TABLE IF NOT EXISTS rule_history (
    gateway TEXT NOT NULL, rule_key TEXT NOT NULL, first_seen TEXT, last_seen TEXT, last_changed TEXT,
    content_hash TEXT, content TEXT, changes INTEGER NOT NULL DEFAULT 0, removed TEXT, PRIMARY KEY (gateway, rule_key));
CREATE TABLE IF NOT EXISTS rule_events (
    id INTEGER PRIMARY KEY, gateway TEXT NOT NULL, rule_key TEXT NOT NULL, time TEXT, event TEXT NOT NULL,
    analysis_id INTEGER, detail TEXT);
CREATE INDEX IF NOT EXISTS rule_events_rule ON rule_events(gateway, rule_key, id);
-- The last event of the in-app inbox each user has seen.
CREATE TABLE IF NOT EXISTS inbox_read (user_id INTEGER PRIMARY KEY, last_id INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS exception_history_exception ON exception_history(exception_id, id);
CREATE TABLE IF NOT EXISTS user_sessions (
    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created TEXT, last_seen TEXT, address TEXT, agent TEXT);
CREATE INDEX IF NOT EXISTS user_sessions_user ON user_sessions(user_id);
CREATE TABLE IF NOT EXISTS notification_channels (
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1,
    target_enc BLOB NOT NULL, secret_enc BLOB, events TEXT, detail TEXT, scope TEXT, created TEXT, username TEXT);
CREATE TABLE IF NOT EXISTS report_schedules (
    id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, format TEXT, cron TEXT,
    recipients_enc BLOB NOT NULL, site TEXT, tag TEXT,
    enabled INTEGER NOT NULL DEFAULT 1, last_sent TEXT, created TEXT, username TEXT);
CREATE TABLE IF NOT EXISTS rule_notes (
    id INTEGER PRIMARY KEY, gateway TEXT NOT NULL, rule_key TEXT NOT NULL, owner TEXT, ticket TEXT,
    comment_enc BLOB, reviewed TEXT, reviewer TEXT, updated TEXT, username TEXT, UNIQUE (gateway, rule_key));
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, name TEXT NOT NULL, prefix TEXT,
    token_hash TEXT UNIQUE NOT NULL, created TEXT, last_used TEXT, expires TEXT);
CREATE INDEX IF NOT EXISTS api_tokens_user ON api_tokens(user_id);
CREATE TABLE IF NOT EXISTS remediations (
    id INTEGER PRIMARY KEY, gateway TEXT NOT NULL, check_name TEXT NOT NULL, rule_key TEXT NOT NULL,
    severity TEXT, summary_enc BLOB, assignee TEXT, due TEXT, status TEXT NOT NULL DEFAULT 'open', note_enc BLOB,
    created TEXT, created_by TEXT, updated TEXT, fixed TEXT, UNIQUE (gateway, check_name, rule_key));
CREATE TABLE IF NOT EXISTS remediation_comments (
    id INTEGER PRIMARY KEY, remediation_id INTEGER NOT NULL, username TEXT NOT NULL, created TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'comment', body_enc BLOB NOT NULL);
CREATE INDEX IF NOT EXISTS remediation_comments_item ON remediation_comments(remediation_id);
CREATE TABLE IF NOT EXISTS teams (name TEXT PRIMARY KEY, created TEXT);
CREATE TABLE IF NOT EXISTS team_members (team TEXT NOT NULL, username TEXT NOT NULL, PRIMARY KEY (team, username));
CREATE TABLE IF NOT EXISTS saved_views (
    id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL, endpoint TEXT NOT NULL, name TEXT NOT NULL, query TEXT NOT NULL,
    shared INTEGER NOT NULL DEFAULT 0, created TEXT);
CREATE TABLE IF NOT EXISTS notices (
    id INTEGER PRIMARY KEY, username TEXT NOT NULL, created TEXT NOT NULL, kind TEXT NOT NULL, text_enc BLOB NOT NULL,
    url TEXT, by_user TEXT, read INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS notices_user ON notices(username, read);
CREATE TABLE IF NOT EXISTS recertifications (
    id INTEGER PRIMARY KEY, gateway TEXT NOT NULL, rule_key TEXT NOT NULL, rule_enc BLOB, owner TEXT NOT NULL,
    requested TEXT NOT NULL, requested_by TEXT, status TEXT NOT NULL DEFAULT 'pending', decided TEXT, decided_by TEXT,
    comment_enc BLOB);
CREATE INDEX IF NOT EXISTS recertifications_gateway ON recertifications(gateway, status);
CREATE UNIQUE INDEX IF NOT EXISTS recertifications_pending ON recertifications(gateway, rule_key)
    WHERE status = 'pending';
CREATE TABLE IF NOT EXISTS review_plans (
    id INTEGER PRIMARY KEY, gateway TEXT, scope TEXT, title_enc BLOB NOT NULL, owner TEXT, period_days INTEGER NOT NULL,
    next_due TEXT NOT NULL, last_done TEXT, last_by TEXT, note_enc BLOB, enabled INTEGER NOT NULL DEFAULT 1,
    created TEXT, created_by TEXT);
"""
# users table of the first releases: role restricted to ('admin', 'viewer') by a CHECK constraint.
USERS_V2 = ("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL, "
            "password_hash TEXT NOT NULL, role TEXT NOT NULL, created TEXT, last_login TEXT)")
# Columns update_run() may write (the names are interpolated into the SQL).
RUN_COLUMNS = frozenset({"kind", "label", "status", "user_id", "queued", "started", "finished",
                         "exit_code", "gateways", "log_enc"})
# Columns added after the first release: (table, column, definition).
_EVENT_LOCK = threading.Lock()


def event_hash(previous, time_, username, action, detail):
    """The hash chained to an event: SHA-256 of the previous hash and of the fields (see eventchain.py)."""
    text = "\x1f".join((previous or "", time_ or "", username or "", action or "", detail or ""))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


MIGRATIONS = (("events", "prev_hash", "TEXT"), ("events", "hash", "TEXT"),
              ("gateways", "ciso_evidence_id", "TEXT"), ("gateways", "ciso_folder_id", "TEXT"),
              ("gateways", "options_enc", "BLOB"),
              # Firewall scope of a user: JSON {"sites": [], "tags": [], "firewalls": []}, NULL = all.
              ("users", "scope", "TEXT"),
              # Accepted risks: approval workflow (existing rows stay approved).
              ("exceptions", "status", "TEXT NOT NULL DEFAULT 'approved'"),
              ("exceptions", "approver", "TEXT"), ("exceptions", "decided", "TEXT"),
              # Accepted risk renewing an earlier one (id of the previous exception).
              ("exceptions", "renews", "INTEGER"),
              # A baseline (JSON list of "CHECK|rule" texts) or a pattern (JSON object) instead of one finding.
              ("exceptions", "keys", "TEXT"), ("exceptions", "pattern", "TEXT"),
              # Temporary rule: date after which the rule must be removed (YYYY-MM-DD).
              ("rule_notes", "expires", "TEXT"),
              # 1 = account disabled: it can no longer sign in, nor use a token or a session.
              ("users", "disabled", "INTEGER NOT NULL DEFAULT 0"),
              # Figures of each analysis for the trends (filled by backfill_analysis_stats for old rows).
              ("analyses", "rules", "INTEGER"), ("analyses", "findings", "INTEGER"),
              ("analyses", "critical", "INTEGER"), ("analyses", "high", "INTEGER"),
              ("analyses", "permissive", "INTEGER"),
              # Scheduled reports: cron expression (replaces the frequency / weekday / hour of the first drafts).
              ("report_schedules", "cron", "TEXT"),
              # 1 = the user must choose a new password before anything else (first sign-in, admin reset).
              ("users", "must_change", "INTEGER NOT NULL DEFAULT 0"),
              # Two-factor authentication (see mfa.py): secret and hashed recovery codes are encrypted.
              ("users", "totp_enabled", "INTEGER NOT NULL DEFAULT 0"), ("users", "totp_secret_enc", "BLOB"),
              ("users", "totp_last", "INTEGER"), ("users", "recovery_enc", "BLOB"))

DEFAULT_SETTINGS = {
    "schedule": "",
    "retention": 30,
    # API firewalls read in parallel during one run (analyses and reports stay sequential).
    "parallel_fetch": 4,
    "wan_interfaces": ["wan"],
    "admin_ports": [22, 23, 80, 443, 161, 3389, 5900, 8080, 8443, 10443],
    "sensitive_ports": [135, 139, 445, 1433, 1521, 2049, 3306, 5432, 6379, 9200, 11211, 27017],
    "unused_days": 30,
    "verify_ssl": True,
    "policy": "",
    # Rules generated by the firewall itself (OPNsense automatic rules) kept in the analyses.
    "automatic_rules": True,
    # CISO Assistant (token encrypted like every setting, never sent back to the browser).
    "ciso_enabled": False,
    "ciso_url": "",
    "ciso_token": "",
    "ciso_folder_id": "",
    "ciso_evidence_id": "",
    "ciso_verify_ssl": True,
    "ciso_ca_pem": "",
    "ciso_auto": False,
    "ciso_observation": "",
    # CISO Assistant: folder (domain) per site, and the change report sent as a second evidence.
    "ciso_site_folders": {},
    "ciso_changes": False,
    "ciso_changes_evidence_id": "",
    # Compliance policies applied on top of the global one: [{"kind": "site"|"tag", "name", "policy"}].
    "scoped_policies": [],
    # Notifications: a risk score rise of at least this many points is a "drift" (see notify.py).
    "notify_drift": 10,
    # Frameworks added by the administrators on the Compliance page (see frameworks.py).
    "custom_frameworks": "",
    # Trust level of each zone, lines "NAME = low|medium|high|critical" (see zones.py); a firewall can override.
    "zone_levels": "",
    # Target zone policy (YAML, see pyfrc2g.analysis.zonepolicy): the services allowed from a zone to another.
    "zone_policy": "",
    # Compliance frameworks (see compliance.py): the ones created or imported, the scope of each (name -> scope),
    # and the names switched off.
    "frameworks": [], "framework_scope": {}, "framework_disabled": [],
    # Name and logo of the organisation, shown on the PDF reports (see branding.py).
    "sla_days": {"CRITICAL": 7, "HIGH": 30, "MEDIUM": 90, "LOW": 0},
    "recert_remind_days": 7, "recert_escalate_days": 14,
    "tsa_url": "", "audit_export_enabled": False, "audit_export_recipients": "", "audit_export_channel": "",
    "org_name": "", "org_accent": "", "org_logo": "", "org_logo_type": "png",
    # Rules not reviewed for this many months are "overdue" in the rule review page (0 = no review).
    "review_months": 12,
    # Maintenance windows (see windows.py) applying to the firewalls without their own; empty = no control.
    "change_windows": "",
    # ... and an API firewall not analysed for this many hours raises "analysis too old" (0 = never).
    "notify_stale_hours": 48,
}


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


PERMISSIVE_CHECK = "ANY_ANY"  # Engine check: pass rule from any source to any destination.
STATS_VERSION = "2"  # Bump to recompute the stored figures of the analyses (see backfill_analysis_stats).


def is_permissive(finding):
    """True for the finding of an any -> any rule (exact check name: policy ids may contain "ANY")."""
    return (finding.get("CHECK") or "") == PERMISSIVE_CHECK


def analysis_stats(data):
    """Return (rules, findings, critical, high, permissive) of an analysis."""
    audit = data.get("audit") or []
    severities = data.get("severities") or {}
    return (len(data.get("rules") or []), len(audit), severities.get("CRITICAL", 0), severities.get("HIGH", 0),
            sum(1 for f in audit if is_permissive(f)))


class Database:
    """Data access layer; one connection is reused per thread (opening one is slow on NFS)."""

    on_event = None  # Optional callable(dict) called with each audit event (syslog / webhook, see audit.py).

    def __init__(self, path, data_dir):
        self.path = path
        self._local = threading.local()
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)
            c.execute("PRAGMA journal_mode=WAL")
            users_sql = c.execute("SELECT sql FROM sqlite_master WHERE name='users'").fetchone()[0]
            if "CHECK" in users_sql:  # Rebuild a legacy users table whose CHECK forbids the operator / auditor roles.
                c.execute("ALTER TABLE users RENAME TO users_old")
                c.execute(USERS_V2)
                c.execute("INSERT INTO users (id, username, password_hash, role, created, last_login) "
                          "SELECT id, username, password_hash, role, created, last_login FROM users_old")
                c.execute("DROP TABLE users_old")
            for table, column, definition in MIGRATIONS:
                if column not in [r[1] for r in c.execute(f"PRAGMA table_info({table})")]:
                    c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
            columns = [r[1] for r in c.execute("PRAGMA table_info(report_schedules)")]
            if "frequency" in columns:  # Schedules of version 1.2: frequency / weekday / hour become a cron expression.
                c.execute("UPDATE report_schedules SET cron = CASE frequency "
                          "WHEN 'daily' THEN '0 ' || hour || ' * * *' "
                          "WHEN 'weekly' THEN '0 ' || hour || ' * * ' || ((weekday + 1) % 7) "
                          "WHEN 'monthly' THEN '0 ' || hour || ' ' || monthday || ' * *' END "
                          "WHERE cron IS NULL AND frequency IN ('daily', 'weekly', 'monthly')")
            salt = c.execute("SELECT value FROM meta WHERE key='salt'").fetchone()
            if salt is None:
                c.execute("INSERT INTO meta (key, value) VALUES ('salt', ?)", (os.urandom(16).hex(),))
                c.execute("INSERT INTO meta (key, value) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
            salt = c.execute("SELECT value FROM meta WHERE key='salt'").fetchone()[0]
        self.cipher = Cipher.load(data_dir, bytes.fromhex(salt))
        with self._conn() as c:
            check = c.execute("SELECT value_enc FROM meta WHERE key='check'").fetchone()
            if check is None:
                c.execute("INSERT INTO meta (key, value_enc) VALUES ('check', ?)", (self.cipher.check_token(),))
            else:
                self.cipher.verify(check[0])
        self._keep_previous_tls_default()
        for name in (path, f"{path}-wal", f"{path}-shm"):  # WAL files hold clear metadata too.
            with contextlib.suppress(OSError):
                os.chmod(name, 0o600)

    def _conn(self):
        if getattr(self._local, "conn", None) is None:
            conn = sqlite3.connect(self.path, timeout=30)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys=ON")
            self._local.conn, self._local.depth, self._local.failed = conn, 0, False
        return _Transaction(self._local)

    # ------------------------------------------------------------------ meta / events

    def _keep_previous_tls_default(self):
        """Version 1.3 verifies TLS certificates by default. An existing installation that never saved this
        setting keeps what it had (not verified) instead of suddenly failing to reach its firewalls."""
        if self.get_meta("tls_default_checked"):
            return
        with self._conn() as c:
            existing = c.execute("SELECT COUNT(*) FROM firewalls").fetchone()[0] > 0
            stored = c.execute("SELECT 1 FROM settings WHERE key='verify_ssl'").fetchone() is not None
        if existing and not stored:
            self.save_settings({"verify_ssl": False})
            self.add_event("system", "tls default kept off",
                           "TLS verification was off before the upgrade: turn it on in Settings when possible")
        self.set_meta("tls_default_checked", "1")

    def get_meta(self, key, default=None):
        with self._conn() as c:
            row = c.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

    def set_meta(self, key, value):
        with self._conn() as c:
            c.execute("INSERT INTO meta (key, value) VALUES (?, ?) "
                      "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

    def add_event(self, username, action, detail=""):
        record = {"time": now(), "username": username or "-", "action": action, "detail": detail}
        with _EVENT_LOCK, self._conn() as c:  # One at a time: each event is chained to the previous one.
            last = c.execute("SELECT hash FROM events ORDER BY id DESC LIMIT 1").fetchone()
            previous = (last[0] if last and last[0] else "")
            c.execute("INSERT INTO events (time, username, action, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
                      (record["time"], record["username"], action, detail, previous,
                       event_hash(previous, record["time"], record["username"], action, detail)))
        if self.on_event:
            try:
                self.on_event(record)
            except Exception:  # An unreachable SIEM must never break the application.
                logging.exception("audit export failed")

    def failed_signins(self, since_minutes=60):
        """{lower-case user name: number of failed sign-ins} in the last minutes."""
        cutoff = datetime.fromtimestamp(time.time() - since_minutes * 60).strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as c:
            rows = c.execute("SELECT lower(username), COUNT(*) FROM events WHERE action='failed sign-in' AND time >= ? "
                             "GROUP BY lower(username)", (cutoff,)).fetchall()
        return {name: count for name, count in rows}

    def events(self, limit=300):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))]

    # ------------------------------------------------------------------ in-app inbox

    def inbox_last(self, user_id):
        """The last event this user has seen in the inbox (the current one the first time: nothing is unread)."""
        with self._conn() as c:
            row = c.execute("SELECT last_id FROM inbox_read WHERE user_id=?", (user_id,)).fetchone()
            if row is None:
                last = c.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
                c.execute("INSERT INTO inbox_read (user_id, last_id) VALUES (?, ?)", (user_id, last))
                return last
            return row[0]

    def inbox_mark(self, user_id):
        with self._conn() as c:
            last = c.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            c.execute("INSERT INTO inbox_read (user_id, last_id) VALUES (?, ?) "
                      "ON CONFLICT(user_id) DO UPDATE SET last_id=excluded.last_id", (user_id, last))

    def inbox_count(self, actions, after):
        marks = ",".join("?" * len(actions))
        with self._conn() as c:
            return c.execute(f"SELECT COUNT(*) FROM events WHERE id > ? AND action IN ({marks})",
                             (after, *actions)).fetchone()[0]

    def inbox_events(self, actions, limit=100):
        marks = ",".join("?" * len(actions))
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                f"SELECT * FROM events WHERE action IN ({marks}) ORDER BY id DESC LIMIT ?", (*actions, limit))]

    # ------------------------------------------------------------------ users

    def count_users(self, role=None):
        with self._conn() as c:
            if role:
                return c.execute("SELECT COUNT(*) FROM users WHERE role=?", (role,)).fetchone()[0]
            return c.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    def user(self, user_id=None, username=None):
        with self._conn() as c:
            if user_id is not None:
                row = c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
            else:
                row = c.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None

    def users(self):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT id, username, role, scope, created, last_login, totp_enabled, "
                                               "disabled FROM users ORDER BY username")]

    def set_user_disabled(self, user_id, disabled):
        """Disable (or enable) an account; a disabled one loses its sessions and API tokens."""
        with self._conn() as c:
            c.execute("UPDATE users SET disabled=? WHERE id=?", (int(bool(disabled)), user_id))
            if disabled:
                c.execute("DELETE FROM user_sessions WHERE user_id=?", (user_id,))
                c.execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,))

    def create_user(self, username, password_hash, role, must_change=False):
        with self._conn() as c:
            cur = c.execute("INSERT INTO users (username, password_hash, role, created, must_change) "
                            "VALUES (?, ?, ?, ?, ?)", (username, password_hash, role, now(), int(must_change)))
            return cur.lastrowid

    def update_user(self, user_id, role=None, password_hash=None, scope=False, must_change=None):
        """scope: dict (restriction), None (all firewalls) or False (unchanged).

        A new password clears must_change unless must_change=True (password chosen by someone else).
        """
        with self._conn() as c:
            if role:
                c.execute("UPDATE users SET role=? WHERE id=?", (role, user_id))
            if password_hash:
                c.execute("UPDATE users SET password_hash=?, must_change=? WHERE id=?",
                          (password_hash, int(bool(must_change)), user_id))
            if scope is not False:
                c.execute("UPDATE users SET scope=? WHERE id=?", (json.dumps(scope) if scope else None, user_id))

    # ------------------------------------------------------------------ two-factor authentication

    def mfa(self, user_id):
        """Return {'enabled', 'secret', 'last', 'recovery': [hashes]} of a user."""
        with self._conn() as c:
            row = c.execute("SELECT totp_enabled, totp_secret_enc, totp_last, recovery_enc FROM users WHERE id=?",
                            (user_id,)).fetchone()
        if row is None:
            return {"enabled": False, "secret": None, "last": 0, "recovery": []}
        return {"enabled": bool(row["totp_enabled"]),
                "secret": self.cipher.decrypt(row["totp_secret_enc"]).decode() if row["totp_secret_enc"] else None,
                "last": row["totp_last"] or 0,
                "recovery": self.cipher.decrypt_json(row["recovery_enc"], []) if row["recovery_enc"] else []}

    def begin_totp(self, user_id, secret):
        """Store a not yet confirmed secret (the second factor is not active until it is confirmed)."""
        with self._conn() as c:
            c.execute("UPDATE users SET totp_secret_enc=?, totp_enabled=0, totp_last=0, recovery_enc=NULL WHERE id=?",
                      (self.cipher.encrypt(secret), user_id))

    def enable_totp(self, user_id, step, recovery_hashes):
        with self._conn() as c:
            c.execute("UPDATE users SET totp_enabled=1, totp_last=?, recovery_enc=? WHERE id=?",
                      (step, self.cipher.encrypt_json(recovery_hashes), user_id))

    def set_recovery(self, user_id, recovery_hashes):
        with self._conn() as c:
            c.execute("UPDATE users SET recovery_enc=? WHERE id=?",
                      (self.cipher.encrypt_json(recovery_hashes), user_id))

    def use_totp_step(self, user_id, step):
        """Remember the last accepted time step: a code cannot be used twice. False if it was already used."""
        with self._conn() as c:
            return c.execute("UPDATE users SET totp_last=? WHERE id=? AND COALESCE(totp_last, 0) < ?",
                             (step, user_id, step)).rowcount > 0

    def disable_totp(self, user_id):
        with self._conn() as c:
            c.execute("UPDATE users SET totp_enabled=0, totp_secret_enc=NULL, totp_last=NULL, recovery_enc=NULL "
                      "WHERE id=?", (user_id,))

    def delete_user(self, user_id):
        with self._conn() as c:
            c.execute("DELETE FROM users WHERE id=?", (user_id,))
            c.execute("DELETE FROM user_sessions WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,))

    # ------------------------------------------------------------------ sign-in sessions

    def add_session(self, token, user_id, address, agent, max_age, limit=0):
        """Register a session; expired ones are dropped and, with a limit, the oldest ones are revoked."""
        cutoff = datetime.fromtimestamp(time.time() - max_age).strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as c:
            c.execute("DELETE FROM user_sessions WHERE last_seen < ?", (cutoff,))
            c.execute("INSERT INTO user_sessions (token, user_id, created, last_seen, address, agent) "
                      "VALUES (?, ?, ?, ?, ?, ?)", (token, user_id, now(), now(), address, (agent or "")[:200]))
            if limit:
                c.execute("DELETE FROM user_sessions WHERE user_id=? AND token NOT IN (SELECT token FROM "
                          "user_sessions WHERE user_id=? ORDER BY created DESC, rowid DESC LIMIT ?)",
                          (user_id, user_id, limit))

    def session_alive(self, token, touch_after=60, max_age=None):
        """True if the session was not revoked and is not older than max_age seconds (absolute limit).

        last_seen is refreshed at most every touch_after seconds.
        """
        with self._conn() as c:
            row = c.execute("SELECT last_seen, created FROM user_sessions WHERE token=?", (token,)).fetchone()
            if row is None:
                return False
            try:
                too_old = max_age and time.time() - datetime.strptime(row[1], "%Y-%m-%d %H:%M:%S").timestamp() > max_age
            except (TypeError, ValueError):
                too_old = False
            if too_old:  # A cookie refreshed again and again does not live for ever.
                c.execute("DELETE FROM user_sessions WHERE token=?", (token,))
                return False
            try:
                age = time.time() - datetime.strptime(row[0], "%Y-%m-%d %H:%M:%S").timestamp()
            except (TypeError, ValueError):
                age = touch_after
            if age >= touch_after:
                c.execute("UPDATE user_sessions SET last_seen=? WHERE token=?", (now(), token))
        return True

    @staticmethod
    def session_ref(token):
        """Public reference of a session (the token itself is a credential and is never listed)."""
        return hashlib.sha256(("session:" + str(token)).encode()).hexdigest()[:20]

    def session_created(self, token):
        with self._conn() as c:
            row = c.execute("SELECT created FROM user_sessions WHERE token=?", (token,)).fetchone()
        return row[0] if row else None

    def sessions(self, user_id=None):
        """Sessions with a `ref` (opaque identifier) and no token."""
        query = ("SELECT s.token, s.user_id, s.created, s.last_seen, s.address, s.agent, u.username "
                 "FROM user_sessions s LEFT JOIN users u ON u.id = s.user_id")
        with self._conn() as c:
            if user_id is not None:
                rows = c.execute(query + " WHERE s.user_id=? ORDER BY s.last_seen DESC", (user_id,))
            else:
                rows = c.execute(query + " ORDER BY s.last_seen DESC")
            result = [dict(r) for r in rows]
        for item in result:
            item["ref"] = self.session_ref(item.pop("token"))
        return result

    def token_of_ref(self, ref):
        """The token of a session reference, or None (only used to revoke it)."""
        with self._conn() as c:
            tokens = [r[0] for r in c.execute("SELECT token FROM user_sessions")]
        return next((t for t in tokens if self.session_ref(t) == ref), None)

    def delete_sessions(self, token=None, user_id=None, except_token=None):
        """Revoke one session (token), or every session of a user (except_token kept). Returns the count."""
        with self._conn() as c:
            if token is not None:
                cur = c.execute("DELETE FROM user_sessions WHERE token=?", (token,))
            else:
                cur = c.execute("DELETE FROM user_sessions WHERE user_id=? AND token IS NOT ?",
                                (user_id, except_token))
            return cur.rowcount

    def touch_login(self, user_id):
        with self._conn() as c:
            c.execute("UPDATE users SET last_login=? WHERE id=?", (now(), user_id))

    # ------------------------------------------------------------------ firewalls

    def firewalls(self):
        """Firewalls with their decrypted configuration."""
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("SELECT * FROM firewalls ORDER BY name")]
        for row in rows:
            row["config"] = self.cipher.decrypt_json(row.pop("config_enc"), {})
        return rows

    def firewall(self, firewall_id):
        return next((f for f in self.firewalls() if f["id"] == firewall_id), None)

    def save_firewall(self, firewall_id, name, gateway_type, enabled, config):
        with self._conn() as c:
            if firewall_id is None:
                cur = c.execute("INSERT INTO firewalls (name, type, enabled, config_enc, created, updated) "
                                "VALUES (?, ?, ?, ?, ?, ?)", (name, gateway_type, int(enabled),
                                                              self.cipher.encrypt_json(config), now(), now()))
                return cur.lastrowid
            c.execute("UPDATE firewalls SET name=?, type=?, enabled=?, config_enc=?, updated=? WHERE id=?",
                      (name, gateway_type, int(enabled), self.cipher.encrypt_json(config), now(), firewall_id))
            return firewall_id

    def delete_firewall(self, firewall_id):
        with self._conn() as c:
            c.execute("DELETE FROM firewalls WHERE id=?", (firewall_id,))

    # ------------------------------------------------------------------ settings

    def settings(self):
        values = dict(DEFAULT_SETTINGS)
        with self._conn() as c:
            for row in c.execute("SELECT key, value_enc FROM settings"):
                values[row["key"]] = self.cipher.decrypt_json(row["value_enc"])
        return values

    def save_settings(self, values):
        with self._conn() as c:
            for key, value in values.items():
                c.execute("INSERT INTO settings (key, value_enc) VALUES (?, ?) "
                          "ON CONFLICT(key) DO UPDATE SET value_enc=excluded.value_enc",
                          (key, self.cipher.encrypt_json(value)))

    # ------------------------------------------------------------------ notifications

    def _channel(self, row):
        channel = dict(row)
        channel["target"] = self.cipher.decrypt(channel.pop("target_enc")).decode()
        secret = channel.pop("secret_enc")
        channel["secret"] = self.cipher.decrypt(secret).decode() if secret else ""
        channel["events"] = [e for e in (channel["events"] or "").split(",") if e]
        channel["scope"] = json.loads(channel["scope"]) if channel["scope"] else None
        return channel

    def channels(self, enabled_only=False):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM notification_channels " + ("WHERE enabled=1 " if enabled_only else "")
                             + "ORDER BY name").fetchall()
        return [self._channel(r) for r in rows]

    def channel(self, channel_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM notification_channels WHERE id=?", (channel_id,)).fetchone()
        return self._channel(row) if row else None

    def add_channel(self, name, kind, target, secret, events, detail, scope, username):
        with self._conn() as c:
            return c.execute(
                "INSERT INTO notification_channels (name, kind, target_enc, secret_enc, events, detail, scope, "
                "created, username) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, kind, self.cipher.encrypt(target), self.cipher.encrypt(secret) if secret else None,
                 ",".join(events), detail, json.dumps(scope) if scope else None, now(), username)).lastrowid

    def set_channel_enabled(self, channel_id, enabled):
        with self._conn() as c:
            c.execute("UPDATE notification_channels SET enabled=? WHERE id=?", (int(enabled), channel_id))

    def delete_channel(self, channel_id):
        with self._conn() as c:
            c.execute("DELETE FROM notification_channels WHERE id=?", (channel_id,))

    def _schedule(self, row):
        schedule = dict(row)
        schedule["recipients"] = json.loads(self.cipher.decrypt(schedule.pop("recipients_enc")).decode())
        return schedule

    def schedules(self):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM report_schedules ORDER BY name").fetchall()
        return [self._schedule(r) for r in rows]

    def schedule(self, schedule_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM report_schedules WHERE id=?", (schedule_id,)).fetchone()
        return self._schedule(row) if row else None

    def add_schedule(self, name, fmt, cron, recipients, site, tag, username):
        with self._conn() as c:  # last_sent = now: only the next slot sends, never a past one.
            return c.execute(
                "INSERT INTO report_schedules (name, format, cron, recipients_enc, site, tag, last_sent, created, "
                "username) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (name, fmt, cron, self.cipher.encrypt(json.dumps(recipients)), site, tag, now(), now(),
                 username)).lastrowid

    def set_schedule_enabled(self, schedule_id, enabled):
        with self._conn() as c:
            c.execute("UPDATE report_schedules SET enabled=? WHERE id=?", (int(enabled), schedule_id))

    def mark_schedule_sent(self, schedule_id, when=None):
        with self._conn() as c:
            c.execute("UPDATE report_schedules SET last_sent=? WHERE id=?", (when or now(), schedule_id))

    def delete_schedule(self, schedule_id):
        with self._conn() as c:
            c.execute("DELETE FROM report_schedules WHERE id=?", (schedule_id,))

    # ------------------------------------------------------------------ rule notes (owner, ticket, review)

    def rule_notes(self, gateway):
        """Return {rule_key: note} of a firewall."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM rule_notes WHERE gateway=?", (gateway,)).fetchall()
        notes = {}
        for row in rows:
            note = dict(row)
            blob = note.pop("comment_enc")
            note["comment"] = self.cipher.decrypt(blob).decode() if blob else ""
            notes[note["rule_key"]] = note
        return notes

    def save_rule_notes(self, gateway, rule_keys, username, owner=None, ticket=None, comment=None, reviewed=False,
                        expires=None):
        """Set the given fields (None = unchanged; "" empties) on rules, and stamp today's date when `reviewed`.
        `expires` is the end date of a temporary rule."""
        today = now()[:10]
        with self._conn() as c:
            for key in rule_keys:
                c.execute("INSERT INTO rule_notes (gateway, rule_key) VALUES (?, ?) "
                          "ON CONFLICT(gateway, rule_key) DO NOTHING", (gateway, key))
                if owner is not None:
                    c.execute("UPDATE rule_notes SET owner=? WHERE gateway=? AND rule_key=?", (owner, gateway, key))
                if ticket is not None:
                    c.execute("UPDATE rule_notes SET ticket=? WHERE gateway=? AND rule_key=?", (ticket, gateway, key))
                if comment is not None:
                    c.execute("UPDATE rule_notes SET comment_enc=? WHERE gateway=? AND rule_key=?",
                              (self.cipher.encrypt(comment) if comment else None, gateway, key))
                if expires is not None:
                    c.execute("UPDATE rule_notes SET expires=? WHERE gateway=? AND rule_key=?",
                              (expires or None, gateway, key))
                if reviewed:
                    c.execute("UPDATE rule_notes SET reviewed=?, reviewer=? WHERE gateway=? AND rule_key=?",
                              (today, username, gateway, key))
                c.execute("UPDATE rule_notes SET updated=?, username=? WHERE gateway=? AND rule_key=?",
                          (now(), username, gateway, key))

    # ------------------------------------------------------------------ compliance: attestations, history

    def attestations(self):
        """{(framework, control id): attestation} of the manual controls."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM compliance_attestations").fetchall()
        result = {}
        for row in rows:
            item = dict(row)
            blob = item.pop("comment_enc")
            item["comment"] = self.cipher.decrypt(blob).decode() if blob else ""
            result[(item["framework"], item["control_id"])] = item
        return result

    def set_attestation(self, framework, control_id, status, username, valid_until="", comment=""):
        with self._conn() as c:
            c.execute("INSERT INTO compliance_attestations (framework, control_id, status, username, attested, "
                      "valid_until, comment_enc) VALUES (?, ?, ?, ?, ?, ?, ?) "
                      "ON CONFLICT(framework, control_id) DO UPDATE SET status=excluded.status, "
                      "username=excluded.username, attested=excluded.attested, valid_until=excluded.valid_until, "
                      "comment_enc=excluded.comment_enc",
                      (framework, control_id, status, username, now()[:10], valid_until or None,
                       self.cipher.encrypt(comment) if comment else None))

    def delete_attestations(self, framework, control_id=None):
        with self._conn() as c:
            if control_id is None:
                c.execute("DELETE FROM compliance_attestations WHERE framework=?", (framework,))
                c.execute("DELETE FROM compliance_history WHERE framework=?", (framework,))
            else:
                c.execute("DELETE FROM compliance_attestations WHERE framework=? AND control_id=?",
                          (framework, control_id))

    def save_compliance_snapshot(self, day, rows):
        """rows = [(framework, site, score, assessed percent, firewalls)]; replaces the lines of the day."""
        with self._conn() as c:
            c.execute("DELETE FROM compliance_history WHERE day=?", (day,))
            c.executemany("INSERT INTO compliance_history (day, framework, site, score, assessed, firewalls) "
                          "VALUES (?, ?, ?, ?, ?, ?)", [(day, *row) for row in rows])

    def compliance_history(self, site="", limit=120):
        """{framework: [{"date", "score", "assessed"}]} for a site ('' = every firewall), oldest first."""
        with self._conn() as c:
            rows = c.execute("SELECT day, framework, score, assessed FROM compliance_history WHERE site=? "
                             "AND score IS NOT NULL ORDER BY day", (site,)).fetchall()
        result = {}
        for row in rows:
            result.setdefault(row["framework"], []).append({"date": row["day"], "score": row["score"],
                                                            "assessed": row["assessed"]})
        return {name: points[-limit:] for name, points in result.items()}

    # ------------------------------------------------------------------ history of the rules

    def rule_history(self, gateway):
        """{rule key: history row} of a firewall (content decoded)."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM rule_history WHERE gateway=?", (gateway,)).fetchall()
        result = {}
        for row in rows:
            item = dict(row)
            item["content"] = json.loads(item["content"]) if item.get("content") else {}
            result[item["rule_key"]] = item
        return result

    def save_rule_history(self, gateway, rows, events):
        """Write the history rows ([dict]) and the events ([(key, time, event, analysis id, detail)])."""
        with self._conn() as c:
            for r in rows:
                c.execute("INSERT INTO rule_history (gateway, rule_key, first_seen, last_seen, last_changed, "
                          "content_hash, content, changes, removed) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
                          "ON CONFLICT(gateway, rule_key) DO UPDATE SET last_seen=excluded.last_seen, "
                          "last_changed=excluded.last_changed, content_hash=excluded.content_hash, "
                          "content=excluded.content, changes=excluded.changes, removed=excluded.removed",
                          (gateway, r["rule_key"], r["first_seen"], r["last_seen"], r["last_changed"],
                           r["content_hash"], json.dumps(r["content"]), r["changes"], r["removed"]))
            c.executemany("INSERT INTO rule_events (gateway, rule_key, time, event, analysis_id, detail) "
                          "VALUES (?, ?, ?, ?, ?, ?)", [(gateway, *e) for e in events])

    def rule_events(self, gateway, rule_key, limit=50):
        """The events of a rule, newest first."""
        with self._conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT time, event, analysis_id, detail FROM rule_events WHERE gateway=? AND rule_key=? "
                "ORDER BY id DESC LIMIT ?", (gateway, rule_key, limit))]

    def delete_rule_history(self, gateway):
        with self._conn() as c:
            c.execute("DELETE FROM rule_history WHERE gateway=?", (gateway,))
            c.execute("DELETE FROM rule_events WHERE gateway=?", (gateway,))

    # ------------------------------------------------------------------ rule changes to validate

    def _change_review(self, row):
        item = dict(row)
        for column, field in (("summary_enc", "summary"), ("detail_enc", "detail"), ("comment_enc", "comment")):
            blob = item.pop(column)
            item[field] = self.cipher.decrypt(blob).decode() if blob else ""
        return item

    def add_change_reviews(self, gateway, analysis_id, changes):
        """Record the changes of an analysis as pending (one per change and rule). Return how many are new."""
        added = 0
        with self._conn() as c:
            for change in changes:
                key = (change.get("RULE ID") or "").strip() or (change.get("RULE") or "").strip()
                cur = c.execute(
                    "INSERT OR IGNORE INTO change_reviews (gateway, analysis_id, change, rule_key, rule_order, "
                    "summary_enc, detail_enc, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    (gateway, analysis_id, change.get("CHANGE") or "", key, str(change.get("RULE ORDER") or ""),
                     self.cipher.encrypt(change.get("RULE") or ""),
                     self.cipher.encrypt(change.get("DETAIL") or "") if change.get("DETAIL") else None, now()))
                added += cur.rowcount
        return added

    def change_reviews(self, status=None, gateways=None, limit=2000):
        """Changes to validate, newest first (a status, and/or only the given firewall names)."""
        query, args = "SELECT * FROM change_reviews", []
        if status:
            query += " WHERE status=?"
            args.append(status)
        with self._conn() as c:
            rows = c.execute(query + " ORDER BY id DESC LIMIT ?", (*args, limit)).fetchall()
        items = [self._change_review(r) for r in rows]
        return items if gateways is None else [i for i in items if i["gateway"] in set(gateways)]

    def count_change_reviews(self, gateways=None, status="pending"):
        """Number of changes in a status (only for the given firewall names when given), without decrypting."""
        with self._conn() as c:
            rows = c.execute("SELECT gateway, COUNT(*) FROM change_reviews WHERE status=? GROUP BY gateway",
                             (status,)).fetchall()
        return sum(n for name, n in rows if gateways is None or name in gateways)

    def decide_change_reviews(self, ids, status, username, ticket="", comment="", gateways=None):
        """Validate ('approved') or reject ('rejected') pending changes. Only the given firewalls when `gateways`
        is set. Return the decided rows."""
        done = []
        with self._conn() as c:
            for review_id in ids:
                row = c.execute("SELECT * FROM change_reviews WHERE id=? AND status='pending'",
                                (review_id,)).fetchone()
                if row is None or (gateways is not None and row["gateway"] not in gateways):
                    continue
                c.execute("UPDATE change_reviews SET status=?, decided_by=?, decided=?, ticket=?, comment_enc=? "
                          "WHERE id=?", (status, username, now(), ticket or None,
                                         self.cipher.encrypt(comment) if comment else None, review_id))
                done.append(self._change_review(row))
        return done

    # ------------------------------------------------------------------ remediation of findings

    def _remediation(self, row):
        item = dict(row)
        blob, note = item.pop("summary_enc"), item.pop("note_enc")
        item["summary"] = self.cipher.decrypt(blob).decode() if blob else ""
        item["note"] = self.cipher.decrypt(note).decode() if note else ""
        return item

    def remediations(self, gateways=None):
        """Every tracked finding (of the given firewall names, or all), newest first."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM remediations ORDER BY id DESC").fetchall()
        items = [self._remediation(r) for r in rows]
        return items if gateways is None else [i for i in items if i["gateway"] in set(gateways)]

    def remediation(self, remediation_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM remediations WHERE id=?", (remediation_id,)).fetchone()
        return self._remediation(row) if row else None

    def track_finding(self, gateway, check, rule_key, severity, summary, assignee, due, note, username):
        """Start tracking a finding (or reopen it when it was already tracked). Return its id."""
        with self._conn() as c:
            c.execute(
                "INSERT INTO remediations (gateway, check_name, rule_key, severity, summary_enc, assignee, due, "
                "note_enc, created, created_by, updated) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(gateway, check_name, rule_key) DO UPDATE SET severity=excluded.severity, "
                "summary_enc=excluded.summary_enc, assignee=excluded.assignee, due=excluded.due, "
                "note_enc=excluded.note_enc, status='open', fixed=NULL, updated=excluded.updated",
                (gateway, check, rule_key, severity, self.cipher.encrypt(summary), assignee, due,
                 self.cipher.encrypt(note) if note else None, now(), username, now()))
            return c.execute("SELECT id FROM remediations WHERE gateway=? AND check_name=? AND rule_key=?",
                             (gateway, check, rule_key)).fetchone()[0]

    def update_remediation(self, remediation_id, assignee=None, due=None, status=None, note=None, fixed=None):
        """Change the given fields (None = unchanged; '' empties the assignee, the due date or the note)."""
        with self._conn() as c:
            if assignee is not None:
                c.execute("UPDATE remediations SET assignee=? WHERE id=?", (assignee, remediation_id))
            if due is not None:
                c.execute("UPDATE remediations SET due=? WHERE id=?", (due or None, remediation_id))
            if note is not None:
                c.execute("UPDATE remediations SET note_enc=? WHERE id=?",
                          (self.cipher.encrypt(note) if note else None, remediation_id))
            if status is not None:
                c.execute("UPDATE remediations SET status=?, fixed=? WHERE id=?", (status, fixed, remediation_id))
            c.execute("UPDATE remediations SET updated=? WHERE id=?", (now(), remediation_id))

    def add_remediation_comment(self, remediation_id, username, body, kind="comment"):
        """Add a comment ("comment") or a line of the history ("event": assigned, status changed...) to a tracked
        finding. Return its id."""
        with self._conn() as c:
            return c.execute("INSERT INTO remediation_comments (remediation_id, username, created, kind, body_enc) "
                             "VALUES (?, ?, ?, ?, ?)",
                             (remediation_id, username, now(), kind, self.cipher.encrypt(body))).lastrowid

    def remediation_comments(self, remediation_id):
        """The comments and history lines of a tracked finding, oldest first."""
        with self._conn() as c:
            rows = c.execute("SELECT * FROM remediation_comments WHERE remediation_id=? ORDER BY id",
                             (remediation_id,)).fetchall()
        return [dict(id=r["id"], username=r["username"], created=r["created"], kind=r["kind"],
                     body=self.cipher.decrypt(r["body_enc"]).decode()) for r in rows]

    def remediation_comment_counts(self):
        """{remediation id: number of comments (history lines not counted)}."""
        with self._conn() as c:
            return {r[0]: r[1] for r in c.execute(
                "SELECT remediation_id, COUNT(*) FROM remediation_comments WHERE kind='comment' "
                "GROUP BY remediation_id")}

    # ------------------------------------------------------------------ notices (what is addressed to one user)

    def add_notice(self, username, kind, text, url="", by=""):
        """A message for one user (a mention, an assignment, a recertification request); it shows in their inbox."""
        url = url if url.startswith("/") and not url.startswith("//") else ""  # A link inside the application only.
        with self._conn() as c:
            return c.execute("INSERT INTO notices (username, created, kind, text_enc, url, by_user) "
                             "VALUES (?, ?, ?, ?, ?, ?)",
                             (username.lower(), now(), kind, self.cipher.encrypt(text), url, by)).lastrowid

    def notices(self, username, limit=100):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM notices WHERE username=? ORDER BY id DESC LIMIT ?",
                             (username.lower(), limit)).fetchall()
        return [dict(id=r["id"], created=r["created"], kind=r["kind"], url=r["url"], by=r["by_user"],
                     unread=not r["read"], text=self.cipher.decrypt(r["text_enc"]).decode()) for r in rows]

    def count_notices(self, username):
        with self._conn() as c:
            return c.execute("SELECT COUNT(*) FROM notices WHERE username=? AND read=0",
                             (username.lower(),)).fetchone()[0]

    def read_notices(self, username):
        with self._conn() as c:
            c.execute("UPDATE notices SET read=1 WHERE username=? AND read=0", (username.lower(),))
        self.prune_notices()

    def prune_notices(self, days=90):
        cutoff = datetime.fromtimestamp(time.time() - days * 86400).strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as c:
            c.execute("DELETE FROM notices WHERE read=1 AND created < ?", (cutoff,))

    # ------------------------------------------------------------------ recertification of rules

    def _recert(self, row):
        item = dict(row)
        blob, comment = item.pop("rule_enc"), item.pop("comment_enc")
        item["rule"] = self.cipher.decrypt(blob).decode() if blob else ""
        item["comment"] = self.cipher.decrypt(comment).decode() if comment else ""
        return item

    def recertifications(self, gateways=None, status=None, owner=None):
        """The recertification requests (of the given firewall names, status, owner), newest first."""
        query, args = "SELECT * FROM recertifications", []
        where = []
        if status:
            where.append("status=?")
            args.append(status)
        if owner:
            where.append("lower(owner)=?")
            args.append(owner.lower())
        if where:
            query += " WHERE " + " AND ".join(where)
        with self._conn() as c:
            rows = c.execute(query + " ORDER BY id DESC", args).fetchall()
        items = [self._recert(r) for r in rows]
        return items if gateways is None else [i for i in items if i["gateway"] in set(gateways)]

    def recertification(self, recert_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM recertifications WHERE id=?", (recert_id,)).fetchone()
        return self._recert(row) if row else None

    def add_recertification(self, gateway, rule_key, rule, owner, username):
        """Ask the owner to recertify a rule. Return the id, or None when a request is already pending."""
        with self._conn() as c:
            cursor = c.execute("INSERT INTO recertifications (gateway, rule_key, rule_enc, owner, requested, "
                               "requested_by) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                               (gateway, rule_key, self.cipher.encrypt(rule), owner, now(), username))
            return cursor.lastrowid if cursor.rowcount else None

    def decide_recertification(self, recert_id, status, username, comment=""):
        with self._conn() as c:
            c.execute("UPDATE recertifications SET status=?, decided=?, decided_by=?, comment_enc=? WHERE id=?",
                      (status, now(), username, self.cipher.encrypt(comment) if comment else None, recert_id))

    # ------------------------------------------------------------------ secrets, event log by period

    def get_secret(self, key):
        """A value kept encrypted in the meta table (None when absent)."""
        with self._conn() as c:
            row = c.execute("SELECT value_enc FROM meta WHERE key=?", (key,)).fetchone()
        return self.cipher.decrypt(row[0]).decode() if row and row[0] else None

    def set_secret(self, key, value):
        with self._conn() as c:
            c.execute("INSERT INTO meta (key, value_enc) VALUES (?, ?) "
                      "ON CONFLICT(key) DO UPDATE SET value_enc=excluded.value_enc", (key, self.cipher.encrypt(value)))

    def events_between(self, start, end, limit=500000):
        """The events whose time is from `start` to `end` (both 'YYYY-MM-DD HH:MM:SS', inclusive), oldest first."""
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM events WHERE time >= ? AND time <= ? ORDER BY id LIMIT ?",
                                               (start, end, limit))]

    def event_rows(self, after_id=0, batch=5000):
        """Every event after `after_id`, oldest first, in batches (a generator): used to check the chain."""
        while True:
            with self._conn() as c:
                rows = [dict(r) for r in c.execute("SELECT * FROM events WHERE id > ? ORDER BY id LIMIT ?",
                                                   (after_id, batch))]
            if not rows:
                return
            yield from rows
            after_id = rows[-1]["id"]

    def event(self, event_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------ teams

    def teams(self):
        """{team name: [member user names]}."""
        with self._conn() as c:
            result = {r[0]: [] for r in c.execute("SELECT name FROM teams ORDER BY lower(name)")}
            for team, username in c.execute("SELECT team, username FROM team_members ORDER BY lower(username)"):
                result.setdefault(team, []).append(username)
        return result

    def save_team(self, name, members):
        with self._conn() as c:
            c.execute("INSERT INTO teams (name, created) VALUES (?, ?) ON CONFLICT(name) DO NOTHING", (name, now()))
            c.execute("DELETE FROM team_members WHERE team=?", (name,))
            for username in members:
                c.execute("INSERT OR IGNORE INTO team_members (team, username) VALUES (?, ?)", (name, username))

    def delete_team(self, name):
        with self._conn() as c:
            c.execute("DELETE FROM team_members WHERE team=?", (name,))
            c.execute("DELETE FROM teams WHERE name=?", (name,))

    def user_teams(self, username):
        with self._conn() as c:
            return [r[0] for r in c.execute("SELECT team FROM team_members WHERE lower(username)=lower(?)",
                                            (username,))]

    # ------------------------------------------------------------------ saved views

    def saved_views(self, user_id, endpoint=None):
        """The views of the user and the shared ones, oldest first."""
        query = ("SELECT v.*, u.username AS owner FROM saved_views v JOIN users u ON u.id = v.user_id "
                 "WHERE (v.user_id=? OR v.shared=1)")
        args = [user_id]
        if endpoint:
            query += " AND v.endpoint=?"
            args.append(endpoint)
        with self._conn() as c:
            return [dict(r) for r in c.execute(query + " ORDER BY v.id", args)]

    def saved_view(self, view_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM saved_views WHERE id=?", (view_id,)).fetchone()
        return dict(row) if row else None

    def add_saved_view(self, user_id, endpoint, name, query, shared):
        with self._conn() as c:
            return c.execute("INSERT INTO saved_views (user_id, endpoint, name, query, shared, created) "
                             "VALUES (?, ?, ?, ?, ?, ?)", (user_id, endpoint, name, query, int(bool(shared)),
                                                           now())).lastrowid

    def delete_saved_view(self, view_id):
        with self._conn() as c:
            c.execute("DELETE FROM saved_views WHERE id=?", (view_id,))

    # ------------------------------------------------------------------ periodic review plans

    def _review_plan(self, row):
        item = dict(row)
        blob, note = item.pop("title_enc"), item.pop("note_enc")
        item["title"] = self.cipher.decrypt(blob).decode() if blob else ""
        item["note"] = self.cipher.decrypt(note).decode() if note else ""
        return item

    def review_plans(self):
        with self._conn() as c:
            rows = c.execute("SELECT * FROM review_plans ORDER BY next_due, id").fetchall()
        return [self._review_plan(r) for r in rows]

    def review_plan(self, plan_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM review_plans WHERE id=?", (plan_id,)).fetchone()
        return self._review_plan(row) if row else None

    def add_review_plan(self, gateway, scope, title, owner, period_days, next_due, note, username):
        with self._conn() as c:
            return c.execute(
                "INSERT INTO review_plans (gateway, scope, title_enc, owner, period_days, next_due, note_enc, created, "
                "created_by) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (gateway or None, scope or None, self.cipher.encrypt(title), owner, period_days, next_due,
                 self.cipher.encrypt(note) if note else None, now(), username)).lastrowid

    def update_review_plan(self, plan_id, owner=None, period_days=None, next_due=None, enabled=None):
        with self._conn() as c:
            for column, value in (("owner", owner), ("period_days", period_days), ("next_due", next_due),
                                  ("enabled", enabled)):
                if value is not None:
                    c.execute(f"UPDATE review_plans SET {column}=? WHERE id=?", (value, plan_id))  # noqa: S608

    def complete_review_plan(self, plan_id, done, next_due, username, note=None):
        with self._conn() as c:
            c.execute("UPDATE review_plans SET last_done=?, last_by=?, next_due=? WHERE id=?",
                      (done, username, next_due, plan_id))
            if note is not None:
                c.execute("UPDATE review_plans SET note_enc=? WHERE id=?",
                          (self.cipher.encrypt(note) if note else None, plan_id))

    def delete_review_plan(self, plan_id):
        with self._conn() as c:
            c.execute("DELETE FROM review_plans WHERE id=?", (plan_id,))

    # ------------------------------------------------------------------ API tokens

    def add_api_token(self, user_id, name, token_hash, prefix, expires):
        with self._conn() as c:
            return c.execute("INSERT INTO api_tokens (user_id, name, prefix, token_hash, created, expires) "
                             "VALUES (?, ?, ?, ?, ?, ?)", (user_id, name, prefix, token_hash, now(), expires)).lastrowid

    def api_token(self, token_hash):
        """Return the token row (with its user) for a hash, or None."""
        with self._conn() as c:
            row = c.execute("SELECT * FROM api_tokens WHERE token_hash=?", (token_hash,)).fetchone()
        return dict(row) if row else None

    def touch_api_token(self, token_id):
        with self._conn() as c:
            c.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (now(), token_id))

    def api_tokens(self, user_id=None):
        query = ("SELECT t.id, t.user_id, t.name, t.prefix, t.created, t.last_used, t.expires, u.username "
                 "FROM api_tokens t LEFT JOIN users u ON u.id = t.user_id")
        with self._conn() as c:
            rows = (c.execute(query + " WHERE t.user_id=? ORDER BY t.id", (user_id,)) if user_id is not None
                    else c.execute(query + " ORDER BY u.username, t.id")).fetchall()
        return [dict(r) for r in rows]

    def delete_user_api_tokens(self, user_id):
        """Revoke every API token of a user (after a change of credentials). Return how many."""
        with self._conn() as c:
            return c.execute("DELETE FROM api_tokens WHERE user_id=?", (user_id,)).rowcount

    def delete_api_token(self, token_id, user_id=None):
        """Delete a token (only if it belongs to user_id when given). Return True if one was deleted."""
        with self._conn() as c:
            if user_id is None:
                return c.execute("DELETE FROM api_tokens WHERE id=?", (token_id,)).rowcount > 0
            return c.execute("DELETE FROM api_tokens WHERE id=? AND user_id=?", (token_id, user_id)).rowcount > 0

    # ------------------------------------------------------------------ uploads

    def add_upload(self, user_id, filename, fmt, content):
        with self._conn() as c:
            cur = c.execute("INSERT INTO uploads (created, user_id, format, size, filename_enc, content_enc) "
                            "VALUES (?, ?, ?, ?, ?, ?)", (now(), user_id, fmt, len(content),
                                                          self.cipher.encrypt(filename), self.cipher.encrypt(content)))
            return cur.lastrowid

    def upload(self, upload_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM uploads WHERE id=?", (upload_id,)).fetchone()
        if row is None:
            return None
        row = dict(row)
        row["filename"] = self.cipher.decrypt_text(row.pop("filename_enc"))
        row["content"] = self.cipher.decrypt(row.pop("content_enc"))
        return row

    def upload_usage(self):
        """(number of stored configuration files, bytes)."""
        with self._conn() as c:
            row = c.execute("SELECT COUNT(*), COALESCE(SUM(size), 0) FROM uploads").fetchone()
        return row[0], row[1]

    def prune_uploads(self, days=1):
        """Delete the files no firewall refers to any more (replaced by a newer upload of the same name)."""
        limit = datetime.fromtimestamp(time.time() - days * 86400).strftime("%Y-%m-%d %H:%M:%S")
        with self._conn() as c:
            cur = c.execute("DELETE FROM uploads WHERE created < ? AND id NOT IN "
                            "(SELECT upload_id FROM gateways WHERE upload_id IS NOT NULL)", (limit,))
            return cur.rowcount

    def uploads(self, limit=100):
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT u.id, u.created, u.format, u.size, u.filename_enc, us.username FROM uploads u "
                "LEFT JOIN users us ON us.id = u.user_id ORDER BY u.id DESC LIMIT ?", (limit,))]
        for row in rows:
            row["filename"] = self.cipher.decrypt_text(row.pop("filename_enc"))
        return rows

    # ------------------------------------------------------------------ gateways

    def gateways(self):
        with self._conn() as c:
            rows = [dict(r) for r in c.execute("SELECT id, name, kind, firewall_id, upload_id, gateway_type, "
                                               "updated, score, level, rules, findings, critical, "
                                               "ciso_evidence_id, ciso_folder_id, options_enc "
                                               "FROM gateways ORDER BY name")]
        for row in rows:
            blob = row.pop("options_enc")
            row["options"] = self.cipher.decrypt_json(blob, None) if blob else None
        return rows

    def gateway(self, name):
        with self._conn() as c:
            row = c.execute("SELECT * FROM gateways WHERE name=?", (name,)).fetchone()
        if row is None:
            return None
        row = dict(row)
        row["state"] = self.cipher.decrypt_json(row.pop("state_enc"), {})
        row["options"] = self.cipher.decrypt_json(row.pop("options_enc"), None) if row.get("options_enc") else None
        return row

    def save_gateway(self, name, kind, gateway_type, state, firewall_id=None, upload_id=None, summary=None):
        """Create or update a gateway (its state files are encrypted)."""
        summary = summary or {}
        with self._conn() as c:
            existing = c.execute("SELECT id FROM gateways WHERE name=?", (name,)).fetchone()
            values = (kind, firewall_id, upload_id, gateway_type, now(), self.cipher.encrypt_json(state))
            if existing is None:
                cur = c.execute("INSERT INTO gateways (name, kind, firewall_id, upload_id, gateway_type, updated, "
                                "state_enc) VALUES (?, ?, ?, ?, ?, ?, ?)", (name, *values))
                gateway_id = cur.lastrowid
            else:
                gateway_id = existing[0]
                c.execute("UPDATE gateways SET kind=?, firewall_id=?, upload_id=?, gateway_type=?, updated=?, "
                          "state_enc=? WHERE id=?", (*values, gateway_id))
            if summary:
                c.execute("UPDATE gateways SET score=?, level=?, rules=?, findings=?, critical=? WHERE id=?",
                          (summary.get("score"), summary.get("level"), summary.get("rules"),
                           summary.get("findings"), summary.get("critical"), gateway_id))
        return gateway_id

    def set_gateway_evidence(self, gateway_id, evidence_id, folder_id=None):
        with self._conn() as c:
            c.execute("UPDATE gateways SET ciso_evidence_id=?, ciso_folder_id=? WHERE id=?",
                      (evidence_id or None, folder_id or None, gateway_id))

    def set_gateway_options(self, gateway_id, options):
        """Own settings of a gateway analysed from a configuration file (encrypted)."""
        with self._conn() as c:
            c.execute("UPDATE gateways SET options_enc=?, ciso_evidence_id=?, ciso_folder_id=? WHERE id=?",
                      (self.cipher.encrypt_json(options), options.get("ciso_evidence_id") or None,
                       options.get("ciso_folder_id") or None, gateway_id))

    # ------------------------------------------------------------------ CISO Assistant uploads

    def add_ciso_upload(self, analysis_id, gateway, evidence_id, ok, message, username):
        with self._conn() as c:
            c.execute("INSERT INTO ciso_uploads (analysis_id, gateway, time, evidence_id, ok, username, "
                      "message_enc) VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (analysis_id, gateway, now(), evidence_id, int(bool(ok)), username,
                       self.cipher.encrypt(message)))

    def ciso_uploads(self, gateway=None, limit=50):
        query = "SELECT * FROM ciso_uploads"
        params = []
        if gateway is not None:
            query += " WHERE gateway=?"
            params.append(gateway)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(query, params)]
        for row in rows:
            row["message"] = self.cipher.decrypt_text(row.pop("message_enc"))
        return rows

    def delete_gateway(self, gateway_id):
        with self._conn() as c:
            row = c.execute("SELECT name FROM gateways WHERE id=?", (gateway_id,)).fetchone()
            if row:  # Rule texts of the firewall go with it.
                c.execute("DELETE FROM change_reviews WHERE gateway=?", (row["name"],))
                c.execute("DELETE FROM rule_history WHERE gateway=?", (row["name"],))
                c.execute("DELETE FROM rule_events WHERE gateway=?", (row["name"],))
            c.execute("DELETE FROM gateways WHERE id=?", (gateway_id,))

    # ------------------------------------------------------------------ analyses / artifacts

    def add_analysis(self, gateway_id, run_id, data, artifacts):
        """Store an analysis (data dict) and its files [(name, mime, bytes)]."""
        risk = data.get("risk") or {}
        stats = analysis_stats(data)
        with self._conn() as c:
            cur = c.execute("INSERT INTO analyses (gateway_id, run_id, created, score, level, fingerprint, data_enc, "
                            "rules, findings, critical, high, permissive) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (gateway_id, run_id, now(), risk.get("score"), risk.get("level"),
                             data.get("fingerprint"), self.cipher.encrypt_json(data), *stats))
            analysis_id = cur.lastrowid
            c.executemany("INSERT INTO artifacts (analysis_id, name, mime, size, content_enc) VALUES (?, ?, ?, ?, ?)",
                          [(analysis_id, name, mime, len(content), self.cipher.encrypt(content))
                           for name, mime, content in artifacts])
        return analysis_id

    def analyses(self, gateway_id):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT id, run_id, created, score, level, fingerprint FROM analyses "
                                               "WHERE gateway_id=? ORDER BY id DESC", (gateway_id,))]

    def score_history(self, gateway_id, limit=30):
        """[{"date", "score"}] of the last analyses, oldest first (clear columns, no decryption)."""
        with self._conn() as c:
            rows = c.execute("SELECT created, score FROM analyses WHERE gateway_id=? AND score IS NOT NULL "
                             "ORDER BY id DESC LIMIT ?", (gateway_id, limit)).fetchall()
        return [{"date": r["created"], "score": r["score"]} for r in reversed(rows)]

    def analysis(self, analysis_id):
        with self._conn() as c:
            row = c.execute("SELECT * FROM analyses WHERE id=?", (analysis_id,)).fetchone()
        if row is None:
            return None
        row = dict(row)
        row["data"] = self.cipher.decrypt_json(row.pop("data_enc"), {})
        return row

    def artifacts(self, analysis_id):
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT id, name, mime, size FROM artifacts WHERE analysis_id=? "
                                               "ORDER BY name", (analysis_id,))]

    def artifact(self, analysis_id, name):
        with self._conn() as c:
            row = c.execute("SELECT name, mime, content_enc FROM artifacts WHERE analysis_id=? AND name=?",
                            (analysis_id, name)).fetchone()
        if row is None:
            return None
        return {"name": row["name"], "mime": row["mime"], "content": self.cipher.decrypt(row["content_enc"])}

    def update_analysis_data(self, analysis_id, data):
        """Replace the data of a stored analysis (accepted risks re-evaluated)."""
        risk = data.get("risk") or {}
        with self._conn() as c:
            c.execute("UPDATE analyses SET score=?, level=?, data_enc=?, rules=?, findings=?, critical=?, high=?, "
                      "permissive=? WHERE id=?",
                      (risk.get("score"), risk.get("level"), self.cipher.encrypt_json(data), *analysis_stats(data),
                       analysis_id))

    def trend(self, gateway_id, limit=120):
        """Figures of the last analyses of a firewall, oldest first (clear columns, no decryption)."""
        with self._conn() as c:
            rows = c.execute("SELECT id, created, score, rules, findings, critical, high, permissive FROM analyses "
                             "WHERE gateway_id=? ORDER BY id DESC LIMIT ?", (gateway_id, limit)).fetchall()
        return [dict(r) for r in reversed(rows)]

    def backfill_analysis_stats(self):
        """Compute the figures of the analyses stored before the trends existed, or with an older definition
        of "permissive" (all of them once, when STATS_VERSION changes). Returns the number of rows."""
        stale = self.get_meta("stats_version") != STATS_VERSION
        with self._conn() as c:
            ids = [r[0] for r in c.execute("SELECT id FROM analyses" + ("" if stale else " WHERE findings IS NULL"))]
        for analysis_id in ids:
            with self._conn() as c:
                row = c.execute("SELECT data_enc FROM analyses WHERE id=?", (analysis_id,)).fetchone()
                if row is None:
                    continue
                data = self.cipher.decrypt_json(row[0], {})
                c.execute("UPDATE analyses SET rules=?, findings=?, critical=?, high=?, permissive=? WHERE id=?",
                          (*analysis_stats(data), analysis_id))
        self.set_meta("stats_version", STATS_VERSION)
        return len(ids)

    def update_gateway_summary(self, gateway_id, summary):
        with self._conn() as c:
            c.execute("UPDATE gateways SET score=?, level=?, rules=?, findings=?, critical=? WHERE id=?",
                      (summary.get("score"), summary.get("level"), summary.get("rules"),
                       summary.get("findings"), summary.get("critical"), gateway_id))

    # ------------------------------------------------------------------ accepted risks

    def exceptions(self, status=None):
        with self._conn() as c:
            if status:
                rows = [dict(r) for r in c.execute("SELECT * FROM exceptions WHERE status=? ORDER BY id DESC",
                                                   (status,))]
            else:
                rows = [dict(r) for r in c.execute("SELECT * FROM exceptions ORDER BY id DESC")]
        for row in rows:
            row["reason"] = self.cipher.decrypt_json(row.pop("reason_enc"), "") if row.get("reason_enc") else ""
            row["keys"] = json.loads(row["keys"]) if row.get("keys") else None
            row["pattern"] = json.loads(row["pattern"]) if row.get("pattern") else None
        return rows

    def _exception_trail(self, c, action, username, exception, detail=""):
        """Append a line to the history of the accepted risks (inside the caller's transaction)."""
        c.execute("INSERT INTO exception_history (exception_id, time, action, username, check_name, gateway, "
                  "rule_key, owner, expires, reason_enc, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                  (exception["id"], now(), action, username, exception["check_name"], exception.get("gateway"),
                   exception.get("rule_key"), exception.get("owner"), exception.get("expires"),
                   exception.get("reason_enc"), detail))

    def add_exception(self, gateway, check, rule_key, reason, owner, expires, username, approver=None, renews=None,
                      keys=None, pattern=None):
        """
        Accepted risk. With an approver it is approved at once, otherwise it waits for a decision. `keys` (a list of
        "CHECK|rule" texts) makes it a baseline, `pattern` (a dict) a suppression pattern.
        """
        with self._conn() as c:
            cur = c.execute("INSERT INTO exceptions (gateway, check_name, rule_key, reason_enc, owner, expires, "
                            "created, username, status, approver, decided, renews, keys, pattern) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (gateway or None, check, rule_key or None, self.cipher.encrypt_json(reason),
                             owner, expires or None, now(), username, "approved" if approver else "pending",
                             approver, now() if approver else None, renews,
                             json.dumps(keys) if keys is not None else None,
                             json.dumps(pattern) if pattern else None))
            row = dict(c.execute("SELECT * FROM exceptions WHERE id=?", (cur.lastrowid,)).fetchone())
            what = "renewed" if renews else ("accepted" if approver else "proposed")
            self._exception_trail(c, what, username, row,
                                  (f"renews #{renews}; " if renews else "") + (f"approved by {approver}" if approver
                                                                                 else "waiting for approval"))
            return cur.lastrowid

    def decide_exception(self, exception_id, approve, approver):
        with self._conn() as c:
            cur = c.execute("UPDATE exceptions SET status=?, approver=?, decided=? WHERE id=? AND status='pending'",
                            ("approved" if approve else "rejected", approver, now(), exception_id))
            row = c.execute("SELECT * FROM exceptions WHERE id=?", (exception_id,)).fetchone()
            if cur.rowcount and row:
                self._exception_trail(c, "approved" if approve else "rejected", approver, dict(row),
                                      f"proposed by {row['username']}")

    def delete_exception(self, exception_id, username="-", detail="removed"):
        with self._conn() as c:
            row = c.execute("SELECT * FROM exceptions WHERE id=?", (exception_id,)).fetchone()
            if row:
                self._exception_trail(c, "removed", username, dict(row), detail)
            c.execute("DELETE FROM exceptions WHERE id=?", (exception_id,))

    def exception_history(self, exception_id=None, limit=1000):
        """History lines, newest first (all of them, or those of one exception and the ones it renewed)."""
        query, args = "SELECT * FROM exception_history", ()
        if exception_id is not None:
            query += " WHERE exception_id=?"
            args = (exception_id,)
        with self._conn() as c:
            rows = [dict(r) for r in c.execute(query + " ORDER BY id DESC LIMIT ?", (*args, limit))]
        for row in rows:
            row["reason"] = self.cipher.decrypt_json(row.pop("reason_enc"), "") if row.get("reason_enc") else ""
        return rows

    def prune_analyses(self, gateway_id, keep):
        """Keep the `keep` most recent analyses of a gateway (artifacts are deleted in cascade)."""
        with self._conn() as c:
            c.execute("DELETE FROM analyses WHERE gateway_id=? AND id NOT IN "
                      "(SELECT id FROM analyses WHERE gateway_id=? ORDER BY id DESC LIMIT ?)",
                      (gateway_id, gateway_id, max(1, int(keep))))

    # ------------------------------------------------------------------ runs

    def new_run(self, kind, label, user_id=None):
        with self._conn() as c:
            cur = c.execute("INSERT INTO runs (kind, label, status, user_id, queued, gateways) "
                            "VALUES (?, ?, 'queued', ?, ?, '[]')", (kind, label, user_id, now()))
            return cur.lastrowid

    def update_run(self, run_id, **fields):
        if "log" in fields:
            fields["log_enc"] = self.cipher.encrypt("\n".join(fields.pop("log")[-500:]))
        if "gateways" in fields:
            fields["gateways"] = json.dumps(fields["gateways"])
        unknown = set(fields) - RUN_COLUMNS
        if unknown:
            raise ValueError(f"Unknown run column(s): {sorted(unknown)}")
        columns = ", ".join(f"{key}=?" for key in fields)  # Whitelisted names only.
        with self._conn() as c:
            c.execute(f"UPDATE runs SET {columns} WHERE id=?", (*fields.values(), run_id))  # noqa: S608

    def _run_row(self, row, with_log=False):
        row = dict(row)
        log = row.pop("log_enc", None)
        row["gateways"] = json.loads(row.get("gateways") or "[]")
        if with_log:
            row["log"] = self.cipher.decrypt_text(log).splitlines() if log else []
        return row

    def run(self, run_id):
        with self._conn() as c:
            row = c.execute("SELECT r.*, u.username FROM runs r LEFT JOIN users u ON u.id = r.user_id "
                            "WHERE r.id=?", (run_id,)).fetchone()
        return self._run_row(row, with_log=True) if row else None

    def runs(self, limit=100, gateway=None, accept=None, scan=5000):
        """Return the latest runs, newest first, that involve `gateway` and satisfy accept(run).

        Reads by batches until `limit` runs match, looking at `scan` runs at most.
        """
        found, last_id, batch = [], None, max(limit * 3, 50)
        looked = 0
        while len(found) < limit and looked < scan:
            with self._conn() as c:
                rows = c.execute("SELECT r.*, u.username FROM runs r LEFT JOIN users u ON u.id = r.user_id "
                                 "WHERE (? IS NULL OR r.id < ?) ORDER BY r.id DESC LIMIT ?",
                                 (last_id, last_id, batch)).fetchall()
            if not rows:
                break
            looked += len(rows)
            last_id = rows[-1]["id"]
            for row in rows:
                run = self._run_row(row)
                if (not gateway or gateway in run["gateways"]) and (accept is None or accept(run)):
                    found.append(run)
                    if len(found) == limit:
                        break
        return found

    def fail_unfinished_runs(self):
        """Mark runs left 'queued' / 'running' by a stopped server as failed."""
        with self._conn() as c:
            c.execute("UPDATE runs SET status='failed', finished=? WHERE status IN ('queued', 'running')", (now(),))


class _Transaction:
    """One transaction per outermost block; the connection is dropped after an sqlite error."""

    def __init__(self, local):
        self.local = local

    def __enter__(self):
        self.local.depth += 1
        return self.local.conn

    def __exit__(self, exc_type, exc, tb):
        self.local.depth -= 1
        if exc_type is not None:
            self.local.failed = True  # an error in a nested block rolls back the whole transaction
        if self.local.depth:
            return False
        failed, self.local.failed = self.local.failed, False
        conn = self.local.conn
        broken = exc_type is not None and issubclass(exc_type, sqlite3.Error)
        try:
            if not failed:
                conn.commit()
            else:
                conn.rollback()
        except sqlite3.Error:
            broken = True
            raise
        finally:
            if broken:
                self.local.conn = None
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
        return False
