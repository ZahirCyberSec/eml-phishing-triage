"""Parse .eml files: headers, authentication results, body and attachments."""
import email
import hashlib
import ipaddress
import re
from email import policy
from email.utils import getaddresses, parseaddr
from pathlib import Path

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _body(msg, kind):
    part = msg.get_body(preferencelist=(kind,))
    if part is None:
        return ""
    try:
        return part.get_content()
    except Exception:
        return ""


def _auth_results(msg):
    text = " ".join(
        str(h) for h in (msg.get_all("Authentication-Results") or [])
    ) + " " + " ".join(str(h) for h in (msg.get_all("Received-SPF") or []))
    result = {}
    for name in ("spf", "dkim", "dmarc"):
        m = re.search(rf"\b{name}=(\w+)", text, re.I)
        if not m and name == "spf":
            m = re.match(r"\s*(\w+)", str(msg.get("Received-SPF", "")))
        result[name] = m.group(1).lower() if m else "none"
    return result


def _received_ips(msg):
    ips = []
    for header in msg.get_all("Received") or []:
        for ip in IP_RE.findall(str(header)):
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if addr.is_global and ip not in ips:
                ips.append(ip)
    return ips


def _attachments(msg):
    items = []
    for part in msg.iter_attachments():
        data = part.get_payload(decode=True) or b""
        items.append({
            "filename": part.get_filename() or "(no name)",
            "content_type": part.get_content_type(),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "md5": hashlib.md5(data).hexdigest(),
        })
    return items


def parse_eml(path):
    """Return a dict describing the email at *path*."""
    path = Path(path)
    msg = email.message_from_bytes(path.read_bytes(), policy=policy.default)
    from_display, from_addr = parseaddr(str(msg.get("From", "")))
    return {
        "file": path.name,
        "subject": str(msg.get("Subject", "")),
        "date": str(msg.get("Date", "")),
        "message_id": str(msg.get("Message-ID", "")),
        "from_display": from_display,
        "from_addr": from_addr.lower(),
        "to": [a.lower() for _, a in getaddresses([str(msg.get("To", ""))]) if a],
        "reply_to": parseaddr(str(msg.get("Reply-To", "")))[1].lower(),
        "return_path": parseaddr(str(msg.get("Return-Path", "")))[1].lower(),
        "x_mailer": str(msg.get("X-Mailer", "")),
        "auth": _auth_results(msg),
        "received_ips": _received_ips(msg),
        "body_text": _body(msg, "plain"),
        "body_html": _body(msg, "html"),
        "attachments": _attachments(msg),
    }
