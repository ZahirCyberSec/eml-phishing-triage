"""Extract indicators of compromise (URLs, domains, IPs, emails)."""
import ipaddress
import re
from html.parser import HTMLParser
from urllib.parse import urlparse

URL_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.I)
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "icloud.com",
             "proton.me", "protonmail.com", "aol.com", "gmx.com", "mail.com"}
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self._href, self._text = [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href") or ""
            self._text = []

    def handle_data(self, data):
        if self._href is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append((self._href.strip(), "".join(self._text).strip()))
            self._href = None


def extract_anchors(html):
    """Return [(href, visible_text)] from HTML."""
    parser = _LinkParser()
    parser.feed(html or "")
    return parser.links


def extract_urls(text):
    return [u.rstrip(".,;:!?") for u in URL_RE.findall(text or "")]


def host_of(url):
    return (urlparse(url).hostname or "").lower()


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def base_domain(domain):
    parts = domain.lower().split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else domain.lower()


def defang(value):
    """Make an IOC safe to share (hxxp, [.] and [@])."""
    return value.replace("http", "hxxp").replace(".", "[.]").replace("@", "[@]")


def extract_iocs(parsed):
    anchors = extract_anchors(parsed["body_html"])
    urls = []
    candidates = (extract_urls(parsed["body_text"]) + extract_urls(parsed["body_html"])
                  + [h for h, _ in anchors if h.lower().startswith("http")])
    for u in candidates:
        if u not in urls:
            urls.append(u)

    # Domains the email really points to (link destinations + sender domains)
    href_hosts = {host_of(h) for h, _ in anchors if h.lower().startswith("http")}
    impersonated = {host_of(t) for h, t in anchors
                    if t.lower().startswith("http") and h.lower().startswith("http")
                    and base_domain(host_of(t)) != base_domain(host_of(h))}
    impersonated -= href_hosts
    hosts = {host_of(u) for u in urls if host_of(u) and not is_ip(host_of(u))}
    sender_domains = {a.split("@")[-1] for a in
                      (parsed["from_addr"], parsed["reply_to"], parsed["return_path"]) if a}
    domains = sorted(d for d in (hosts | sender_domains)
                     if d not in impersonated and d not in FREE_MAIL)

    ips = list(parsed["received_ips"])
    for u in urls:
        h = host_of(u)
        if is_ip(h) and h not in ips:
            ips.append(h)
    emails = sorted(set(EMAIL_RE.findall(parsed["body_text"] + " " + parsed["body_html"]))
                    | {a for a in [parsed["from_addr"], parsed["reply_to"]] if a})
    return {
        "urls": urls,
        "domains": domains,
        "impersonated_domains": sorted(impersonated),
        "ips": ips,
        "emails": emails,
        "anchors": anchors,
        "hashes": [{"filename": a["filename"], "sha256": a["sha256"]}
                   for a in parsed["attachments"]],
    }