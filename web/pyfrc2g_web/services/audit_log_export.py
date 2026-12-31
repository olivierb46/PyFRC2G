"""
Signed export of the event log for a period. The result is a ZIP archive with

- events.csv and events.jsonl: the events of the period, oldest first;
- manifest.json: the period, who exported, when, the number of events and the SHA-256 of each file;
- manifest.sig: the Ed25519 signature of manifest.json;
- public-key.pem and VERIFY.txt: the public key of this installation and how to check the signature.

Whoever changes an event in a file breaks the hash in the manifest; whoever changes the manifest breaks the
signature. The private key never leaves the installation (it is kept encrypted in the database); give the
fingerprint of the public key to the people who will check the files, by another way than the archive itself.
"""

import base64
import csv
import hashlib
import io
import json
import threading
import zipfile
from datetime import date, datetime, timedelta

from pyfrc2g_web import csv_sanitizer
from pyfrc2g_web.services import event_integrity

KEY = "audit_signing_key"          # The key of the first versions (before the rotation).
KEYS = "audit_signing_keys"        # The registry: every key the installation has had, newest last.
_LOCK = threading.Lock()
FIELDS = ("id", "time", "username", "action", "detail", "prev_hash", "hash")
MAX_EVENTS = 500000
MAX_ARCHIVE = 100 * 1024 * 1024
MAX_PERIOD_DAYS = 366


class ExportError(ValueError):
    pass


def _crypto():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

    return serialization, Ed25519PrivateKey, Ed25519PublicKey


def fingerprint(pem):
    """SHA-256 of the public key (DER), as groups of hex digits that people can read to each other."""
    serialization = _crypto()[0]
    der = serialization.load_pem_public_key(pem).public_bytes(serialization.Encoding.DER,
                                                              serialization.PublicFormat.SubjectPublicKeyInfo)
    digest = hashlib.sha256(der).hexdigest()
    return ":".join(digest[i:i + 4] for i in range(0, len(digest), 4))


def _new_entry(number, moment=None):
    """A new key: {"id", "created", "retired", "public", "private", "fingerprint"}."""
    serialization, Ed25519PrivateKey, _ = _crypto()
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"id": f"k{number}", "created": (moment or datetime.now()).strftime("%Y-%m-%d %H:%M:%S"), "retired": None,
            "public": public.decode(), "fingerprint": fingerprint(public),
            "private": key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                         serialization.NoEncryption()).decode()}


def registry(db):
    """The keys the installation has had, oldest first. The first call creates the first key (or takes over the
    key of the first versions)."""
    serialization = _crypto()[0]
    with _LOCK:
        raw = db.get_secret(KEYS)
        if raw:
            return json.loads(raw)
        legacy = db.get_secret(KEY)
        if legacy:
            public = serialization.load_pem_private_key(legacy.encode(), password=None).public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
            keys = [{"id": "k1", "created": "before the rotation", "retired": None, "public": public.decode(),
                     "fingerprint": fingerprint(public), "private": legacy}]
        else:
            keys = [_new_entry(1)]
        db.set_secret(KEYS, json.dumps(keys))
        return keys


def active(db):
    """The key that signs now."""
    return next(k for k in reversed(registry(db)) if not k["retired"])


def private_key(db):
    return _crypto()[0].load_pem_private_key(active(db)["private"].encode(), password=None)


def public_pem(db, key_id=None):
    """The public key (PEM bytes) of the active key, or of the key `key_id`."""
    keys = registry(db)
    entry = next((k for k in keys if k["id"] == key_id), None) if key_id else active(db)
    if entry is None:
        raise ExportError("Unknown key.")
    return entry["public"].encode()


def rotate(db, username, moment=None):
    """Retire the active key (its private part is destroyed) and create the next one. Return the new entry (public
    fields only)."""
    with _LOCK:
        raw = db.get_secret(KEYS)
    keys = registry(db) if not raw else json.loads(raw)
    with _LOCK:
        stamp = (moment or datetime.now()).strftime("%Y-%m-%d %H:%M:%S")
        for k in keys:
            if not k["retired"]:
                k["retired"], k["private"] = stamp, None  # A retired key can no longer sign anything.
        new = _new_entry(len(keys) + 1, moment)
        keys.append(new)
        db.set_secret(KEYS, json.dumps(keys))
    db.add_event(username, "audit signing key rotated", f"new key {new['id']} {new['fingerprint'][:19]}")
    return {k: v for k, v in new.items() if k != "private"}


def keys(db):
    """The registry without the private parts, for display."""
    return [{k: v for k, v in entry.items() if k != "private"} for entry in registry(db)]


def _sha(content):
    return hashlib.sha256(content).hexdigest()


def parse_period(start, end, today=None):
    """('YYYY-MM-DD' strings) -> (first moment, last moment, start date, end date). Raise ExportError."""
    today = today or date.today()
    try:
        first = date.fromisoformat((start or "").strip())
        last = date.fromisoformat((end or "").strip()) if (end or "").strip() else today
    except ValueError as e:
        raise ExportError("Dates: YYYY-MM-DD.") from e
    if last < first:
        raise ExportError("The end of the period is before its start.")
    if (last - first).days > MAX_PERIOD_DAYS:
        raise ExportError(f"A period is {MAX_PERIOD_DAYS} days at most.")
    return f"{first} 00:00:00", f"{last} 23:59:59", first, last


def _csv(rows):
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(FIELDS)
    for r in rows:
        writer.writerow([csv_sanitizer.cell(r[k]) for k in FIELDS])  # Spreadsheet formulas are neutralised.
    return out.getvalue().encode("utf-8")


def _jsonl(rows):
    return "\n".join(json.dumps({k: r[k] for k in FIELDS}, ensure_ascii=False, sort_keys=True)
                     for r in rows).encode("utf-8") + (b"\n" if rows else b"")


def build(db, start, end, username, moment=None, timestamper=None):
    """The signed ZIP of the events from `start` to `end` ('YYYY-MM-DD'). Return (bytes, manifest). The manifest
    returned has a "timestamp" entry (what happened with the timestamp authority); it is not part of the file."""
    first, last, d1, d2 = parse_period(start, end)
    rows = db.events_between(first, last, MAX_EVENTS + 1)
    if len(rows) > MAX_EVENTS:
        raise ExportError(f"More than {MAX_EVENTS} events: choose a shorter period.")
    files = {"events.csv": _csv(rows), "events.jsonl": _jsonl(rows)}
    ids = [r["id"] for r in rows]
    entry = active(db)
    key, pem = private_key(db), entry["public"].encode()
    chained = [r for r in rows if r.get("hash")]
    manifest = {
        "format": "pyfrc2g-audit-export/2", "period": {"from": str(d1), "to": str(d2)}, "events": len(rows),
        "first_id": ids[0] if ids else None, "last_id": ids[-1] if ids else None,
        "contiguous": bool(ids) and ids[-1] - ids[0] + 1 == len(ids),
        "chain": {"events": len(chained), "first_prev_hash": chained[0].get("prev_hash") or "" if chained else "",
                  "last_hash": chained[-1]["hash"] if chained else ""},
        "exported_by": username, "exported_at": (moment or datetime.now()).strftime("%Y-%m-%d %H:%M:%S"),
        "files": {name: {"sha256": _sha(content), "bytes": len(content)} for name, content in sorted(files.items())},
        "signature": {"algorithm": "Ed25519", "key_id": entry["id"], "public_key_fingerprint": fingerprint(pem)},
    }
    body = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
    signature = key.sign(body)
    note = "no timestamp authority configured"
    stamp = None
    if timestamper is None:
        url = (db.settings().get("tsa_url") or "").strip()
        timestamper = (lambda data: _ask_authority(db, url, data)) if url else None
    if timestamper:
        try:
            stamp = timestamper(body)
            note = "timestamped"
        except Exception as e:  # The export is still useful: it is only less strong.
            note = f"timestamp failed ({e.__class__.__name__}: {str(e)[:120]})"
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
        archive.writestr("manifest.json", body)
        archive.writestr("manifest.sig", base64.b64encode(signature) + b"\n")
        archive.writestr("public-key.pem", pem)
        if stamp:
            archive.writestr("manifest.tsr", stamp)
        archive.writestr("VERIFY.txt", _verify_text(manifest, bool(stamp)))
    return out.getvalue(), {**manifest, "timestamp": note}


def _ask_authority(db, url, data):
    """Send the timestamp request for `data` to the authority and return the checked answer (DER)."""
    import secrets

    import requests

    from pyfrc2g_web.services import notify, trusted_timestamp

    cfg = db.notifier.cfg if getattr(db, "notifier", None) else notify.settings_from_env()
    notify.check_url("webhook", url, cfg)
    from urllib.parse import urlparse

    host = urlparse(url).hostname or ""
    address = notify._check_host(host, cfg["allow_private"])[0]
    with notify.pinned_host(host, address):
        reply = requests.post(url, data=trusted_timestamp.request(data, secrets.randbits(63)), timeout=15,
                              allow_redirects=False,
                              headers={"Content-Type": "application/timestamp-query", "User-Agent": "pyfrc2g-web"})
    reply.raise_for_status()
    trusted_timestamp.check(reply.content, data)
    return reply.content


def _verify_text(manifest, stamped=False):
    lines = (
        "How to check this export\n\n"
        "1. Compare the fingerprint of public-key.pem with the one you were given by the administrator:\n"
        f"   {manifest['signature']['public_key_fingerprint']}   (key {manifest['signature'].get('key_id', '')})\n"
        "   openssl pkey -pubin -in public-key.pem -outform DER | openssl dgst -sha256\n\n"
        "2. Check the signature of the manifest (OpenSSL 3):\n"
        "   base64 -d manifest.sig > manifest.sig.bin\n"
        "   openssl pkeyutl -verify -pubin -inkey public-key.pem -rawin -in manifest.json -sigfile manifest.sig.bin\n\n"
        "3. Check the files against the manifest:\n"
        "   sha256sum events.csv events.jsonl   (compare with the sha256 values of manifest.json)\n\n"
        "4. The events are chained: each one carries the hash of the one before (prev_hash) and its own (hash),\n"
        "   SHA-256 of prev_hash, time, username, action and detail joined with the character 0x1f. The first\n"
        "   prev_hash and the last hash are in the manifest (chain). Check events.jsonl, not the CSV: the CSV\n"
        "   neutralises the cells that start with = + - or @.\n\n")
    if stamped:
        lines += (
            "5. manifest.tsr is an RFC 3161 timestamp of manifest.json from a timestamp authority. Check it with the\n"
            "   certificate of that authority (its CA, from its web site):\n"
            "   openssl ts -verify -data manifest.json -in manifest.tsr -CAfile tsa-ca.pem\n\n")
    return lines + "The application also checks an archive: Administration > Event log > Check a signed export.\n"


def verify(db, archive_bytes):
    """Check an archive made by this installation (with any key it has had). Return {"ok", "problems", "manifest",
    "key": {"id", "fingerprint", "created", "retired"} or None, "timestamp": {...} or None}."""
    problems = []
    fail = lambda text: {"ok": False, "problems": [text], "manifest": None, "key": None, "timestamp": None}  # noqa: E731
    try:
        archive = zipfile.ZipFile(io.BytesIO(archive_bytes))
    except zipfile.BadZipFile:
        return fail("This is not a ZIP archive.")
    infos = {i.filename: i for i in archive.infolist()}
    if sum(i.file_size for i in infos.values()) > MAX_ARCHIVE:
        return fail("The archive is too large once unpacked.")
    if any(n not in infos for n in ("manifest.json", "manifest.sig")):
        return fail("manifest.json or manifest.sig is missing.")
    body = archive.read("manifest.json")
    try:
        manifest = json.loads(body)
        signature = base64.b64decode(archive.read("manifest.sig").strip(), validate=True)
    except ValueError:
        return fail("The manifest or its signature cannot be read.")
    from cryptography.exceptions import InvalidSignature

    serialization = _crypto()[0]
    wanted = (manifest.get("signature") or {}).get("public_key_fingerprint")
    entry = next((k for k in registry(db) if k["fingerprint"] == wanted), None)
    if entry is None:
        problems.append("The key that signed this archive is not one of the keys of this installation.")
    else:
        try:
            serialization.load_pem_public_key(entry["public"].encode()).verify(signature, body)
        except InvalidSignature:
            problems.append("The signature does not match the manifest: it was changed, or it was not signed by this "
                            "installation.")
        exported = manifest.get("exported_at") or ""
        if entry["retired"] and exported > entry["retired"]:
            problems.append(f"This key was retired on {entry['retired']}, before the archive says it was made.")
        if entry["created"][:1].isdigit() and exported and exported < entry["created"]:
            problems.append(f"This key was created on {entry['created']}, after the archive says it was made.")
    for name, info in sorted((manifest.get("files") or {}).items()):
        if name not in infos:
            problems.append(f"{name} is missing from the archive.")
        elif _sha(archive.read(name)) != info.get("sha256"):
            problems.append(f"{name} was changed: its SHA-256 differs from the manifest.")
    chain = manifest.get("chain")
    if chain and "events.jsonl" in infos:
        try:
            rows = [json.loads(line) for line in archive.read("events.jsonl").decode("utf-8").splitlines() if line]
            if not all(isinstance(r, dict) for r in rows):
                raise ValueError
        except ValueError:
            problems.append("events.jsonl cannot be read.")
            rows = []
        chained = [r for r in rows if r.get("hash")]
        problems += event_integrity.check_rows(rows)
        if chained and (chained[0].get("prev_hash") or "") != chain.get("first_prev_hash"):
            problems.append("The first event of the chain does not match the manifest.")
        if chained and chained[-1]["hash"] != chain.get("last_hash"):
            problems.append("The last event of the chain does not match the manifest.")
        if len(chained) != chain.get("events"):
            problems.append("The number of chained events differs from the manifest.")
        for row in chained[:1] + chained[-1:]:  # The installation still holds the same events?
            now = db.event(row["id"])
            if now is not None and now.get("hash") != row["hash"]:
                problems.append(f"Event {row['id']} is not the same in the database: it was changed after the export.")
    stamp = None
    if "manifest.tsr" in infos:
        from pyfrc2g_web.services import trusted_timestamp

        try:
            stamp = trusted_timestamp.check(archive.read("manifest.tsr"), body)
        except trusted_timestamp.TimestampError as e:
            problems.append(f"Timestamp: {e}")
    key = {k: entry[k] for k in ("id", "fingerprint", "created", "retired")} if entry else None
    return {"ok": not problems, "problems": problems, "manifest": manifest, "key": key, "timestamp": stamp}


def scheduled(db, today=None, notifier=None):
    """Once a month: the signed export of the previous month, sent to the recipients and/or the channel of the
    settings. Return True when one was sent."""
    settings = db.settings()
    if not settings.get("audit_export_enabled"):
        return False
    today = today or date.today()
    start, end = default_period(today)
    if db.get_meta("audit_export_period") == start:
        return False
    notifier = notifier or getattr(db, "notifier", None)
    if notifier is None:
        return False
    db.set_meta("audit_export_period", start)  # Mark first: a failure is not retried every day.
    content, manifest = build(db, start, end, "system")
    lines = [f"Signed export of the event log: {start} to {end}", f"{manifest['events']} event(s), key "
             f"{manifest['signature']['key_id']} {manifest['signature']['public_key_fingerprint'][:19]}",
             f"Last chained event: {manifest['chain']['last_hash'][:16] or '-'}", f"Timestamp: {manifest['timestamp']}"]
    sent = 0
    from pyfrc2g_web.services import notify

    attachment = (f"pyfrc2g-audit-{start}_{end}.zip", "application/zip", content)
    if settings.get("audit_export_recipients") and notifier.cfg["smtp"]:
        recipients = notify.parse_recipients(settings["audit_export_recipients"], notifier.cfg)
        channel = {"name": "audit-export", "kind": "email", "target": json.dumps(recipients)}
        notifier.submit(channel, {"subject": f"[PyFRC2G] Signed audit log {start} to {end}", "lines": lines,
                                  "attachments": [attachment] if len(content) <= 15 * 1024 * 1024 else []},
                        "signed audit export")
        sent += 1
    name = settings.get("audit_export_channel") or ""
    channel = next((c for c in db.channels(enabled_only=True) if c["name"] == name and c["kind"] != "email"), None)
    if channel:
        notifier.submit(channel, {"subject": f"[PyFRC2G] Signed audit log {start} to {end}", "lines": lines},
                        "signed audit export")
        sent += 1
    db.add_event("system", "signed audit export", f"{start} to {end}: {manifest['events']} event(s), sent to {sent} "
                 "destination(s)")
    return bool(sent)


def default_period(today=None):
    """The previous calendar month, as ('YYYY-MM-DD', 'YYYY-MM-DD')."""
    today = today or date.today()
    end = today.replace(day=1) - timedelta(days=1)
    return str(end.replace(day=1)), str(end)
