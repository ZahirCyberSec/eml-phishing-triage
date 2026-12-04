"""Rule-based phishing risk scoring."""
from .ioc import base_domain, host_of, is_ip

SUSPICIOUS_TLDS = {"zip", "xyz", "top", "click", "tk", "ml", "ga", "cf", "gq",
                   "work", "support", "country", "kim", "icu"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly",
              "buff.ly", "rebrand.ly", "cutt.ly"}
DANGEROUS_EXT = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".lnk",
                 ".iso", ".img", ".hta", ".jar", ".docm", ".xlsm", ".html", ".htm"}
URGENT_WORDS = ["urgent", "immediately", "within 24 hours", "account suspended",
                "action required", "final notice", "expires today", "last warning"]
CREDENTIAL_WORDS = ["verify your", "confirm your", "password", "login", "log in",
                    "sign in", "update your account", "security alert"]


def score_email(parsed, iocs):
    """Return (score 0-100, verdict, findings list of (points, message))."""
    findings = []

    def add(points, message):
        findings.append((points, message))

    auth = parsed["auth"]
    for name in ("spf", "dkim", "dmarc"):
        if auth[name] in ("fail", "softfail", "permerror"):
            add(15, f"{name.upper()} check result: {auth[name]}")

    from_dom = base_domain(parsed["from_addr"].split("@")[-1]) if parsed["from_addr"] else ""
    if parsed["reply_to"]:
        rt = base_domain(parsed["reply_to"].split("@")[-1])
        if rt != from_dom:
            add(15, f"Reply-To domain ({rt}) differs from From domain ({from_dom})")
    if parsed["return_path"]:
        rp = base_domain(parsed["return_path"].split("@")[-1])
        if rp != from_dom:
            add(10, f"Return-Path domain ({rp}) differs from From domain ({from_dom})")
    if "@" in parsed["from_display"] and \
            parsed["from_display"].strip().lower() != parsed["from_addr"]:
        add(15, "Display name contains a different email address (spoofing)")

    for url in iocs["urls"]:
        host = host_of(url)
        if is_ip(host):
            add(20, f"URL uses a raw IP address: {url}")
        elif base_domain(host) in SHORTENERS:
            add(10, f"URL shortener used: {host}")
        elif host.split(".")[-1] in SUSPICIOUS_TLDS:
            add(10, f"Suspicious TLD in URL: {host}")
        if "xn--" in host:
            add(15, f"Punycode (possible look-alike domain): {host}")
        if url.lower().startswith("http://"):
            add(5, f"Unencrypted HTTP link: {url}")

    for href, text in iocs["anchors"]:
        if text.lower().startswith("http") and href.lower().startswith("http"):
            if base_domain(host_of(text)) != base_domain(host_of(href)):
                add(20, f"Link text shows {host_of(text)} but goes to {host_of(href)}")

    content = (parsed["subject"] + " " + parsed["body_text"] + " " +
               parsed["body_html"]).lower()
    urgent = [w for w in URGENT_WORDS if w in content]
    if urgent:
        add(10, "Urgency language: " + ", ".join(urgent))
    cred = [w for w in CREDENTIAL_WORDS if w in content]
    if cred:
        add(10, "Credential-harvesting language: " + ", ".join(cred))

    for att in parsed["attachments"]:
        name = att["filename"].lower()
        ext = "." + name.rsplit(".", 1)[-1] if "." in name else ""
        if ext in DANGEROUS_EXT:
            add(25, f"Dangerous attachment type: {att['filename']}")
            if name.count(".") >= 2:
                add(20, f"Double extension (disguised file): {att['filename']}")

    score = min(100, sum(p for p, _ in findings))
    verdict = ("HIGH RISK - likely phishing" if score >= 60
               else "SUSPICIOUS - investigate" if score >= 30
               else "LOW RISK")
    return score, verdict, findings
