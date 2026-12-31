"""
RFC 3161 timestamps: a trusted time-stamping authority (TSA) signs the hash of a file together with the time, which
proves the file existed at that moment and has not changed since. The application sends the request (ASN.1 built
by hand: it is a fixed, tiny structure) and keeps the answer (manifest.tsr) next to the signed export. The answer is
checked here for its status and for the hash it covers; the TSA's signature is checked with OpenSSL (VERIFY.txt).
"""

import hashlib
import re

SHA256_OID = bytes.fromhex("0609608648016503040201")  # OBJECT IDENTIFIER 2.16.840.1.101.3.4.2.1
MAX_RESPONSE = 64 * 1024


class TimestampError(ValueError):
    pass


def _der(tag, content):
    size = len(content)
    if size < 0x80:
        head = bytes([tag, size])
    else:
        raw = size.to_bytes((size.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(raw)]) + raw
    return head + content


def request(data, nonce=None):
    """The DER TimeStampReq asking for the timestamp of `data` (SHA-256), with certificates in the answer."""
    digest = hashlib.sha256(data).digest()
    imprint = _der(0x30, _der(0x30, SHA256_OID + b"\x05\x00") + _der(0x04, digest))
    body = _der(0x02, b"\x01") + imprint
    if nonce is not None:
        raw = nonce.to_bytes(8, "big")
        body += _der(0x02, (b"\x00" if raw[0] & 0x80 else b"") + raw)
    body += _der(0x01, b"\xff")  # certReq TRUE
    return _der(0x30, body)


def _read(buffer, at):
    """(tag, content start, content end) of the DER element at `at`."""
    tag, first = buffer[at], buffer[at + 1]
    if first < 0x80:
        return tag, at + 2, at + 2 + first
    count = first & 0x7F
    size = int.from_bytes(buffer[at + 2:at + 2 + count], "big")
    return tag, at + 2 + count, at + 2 + count + size


def check(response, data):
    """Check an answer for `data`. Return {"status", "time"}; raise TimestampError when it is not a granted
    timestamp that covers the SHA-256 of `data`."""
    if not response or len(response) > MAX_RESPONSE:
        raise TimestampError("The timestamp answer is empty or too large.")
    try:
        tag, start, end = _read(response, 0)
        if tag != 0x30 or end > len(response):
            raise ValueError
        tag, s_start, s_end = _read(response, start)        # PKIStatusInfo
        tag2, i_start, i_end = _read(response, s_start)     # status INTEGER
        if tag != 0x30 or tag2 != 0x02:
            raise ValueError
        status = int.from_bytes(response[i_start:i_end], "big")
    except (IndexError, ValueError) as e:
        raise TimestampError("The timestamp answer cannot be read.") from e
    if status not in (0, 1):
        raise TimestampError(f"The authority refused the timestamp (status {status}).")
    if hashlib.sha256(data).digest() not in response:
        raise TimestampError("The timestamp does not cover this file.")
    found = re.search(rb"\x18\x0f(\d{14})Z", response)
    moment = None
    if found:
        t = found.group(1).decode()
        moment = f"{t[0:4]}-{t[4:6]}-{t[6:8]} {t[8:10]}:{t[10:12]}:{t[12:14]} UTC"
    return {"status": "granted" if status == 0 else "granted with modifications", "time": moment}
