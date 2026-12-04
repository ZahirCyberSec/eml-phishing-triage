"""Write JSON and HTML investigation reports."""
import html
import json
from datetime import datetime
from pathlib import Path

from .ioc import defang


def write_json(result, path):
    Path(path).write_text(json.dumps(result, indent=2, default=str), encoding="utf-8")


def _list(items):
    return "".join(f"<li>{html.escape(str(i))}</li>" for i in items) or "<li>None</li>"


def write_html(result, path):
    p, ioc = result["email"], result["iocs"]
    color = {"HIGH": "#c0392b", "SUSP": "#e67e22"}.get(result["verdict"][:4], "#27ae60")
    findings = "".join(
        f"<tr><td>+{pts}</td><td>{html.escape(msg)}</td></tr>"
        for pts, msg in result["findings"]
    ) or "<tr><td colspan=2>No indicators found</td></tr>"
    atts = "".join(
        f"<tr><td>{html.escape(a['filename'])}</td><td>{a['size']}</td>"
        f"<td><code>{a['sha256']}</code></td></tr>" for a in p["attachments"]
    ) or "<tr><td colspan=3>No attachments</td></tr>"
    doc = f"""<!DOCTYPE html><html><head><meta charset="utf-8">
<title>Phishing Investigation - {html.escape(p['file'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:2rem auto;max-width:900px;color:#222}}
h1{{margin-bottom:0}} .badge{{background:{color};color:#fff;padding:.4rem .8rem;border-radius:6px;font-weight:bold}}
table{{border-collapse:collapse;width:100%;margin:.5rem 0 1.5rem}}td,th{{border:1px solid #ccc;padding:.4rem;text-align:left;vertical-align:top}}
code{{word-break:break-all;font-size:.85em}}</style></head><body>
<h1>Phishing Investigation Report</h1>
<p>File: <b>{html.escape(p['file'])}</b> &middot; Generated {datetime.now():%Y-%m-%d %H:%M}</p>
<p><span class="badge">{html.escape(result['verdict'])}</span> &nbsp; Risk score: <b>{result['score']}/100</b></p>
<h2>Email details</h2><table>
<tr><th>Subject</th><td>{html.escape(p['subject'])}</td></tr>
<tr><th>From</th><td>{html.escape(p['from_display'])} &lt;{html.escape(p['from_addr'])}&gt;</td></tr>
<tr><th>To</th><td>{html.escape(', '.join(p['to']))}</td></tr>
<tr><th>Reply-To</th><td>{html.escape(p['reply_to'] or '-')}</td></tr>
<tr><th>Return-Path</th><td>{html.escape(p['return_path'] or '-')}</td></tr>
<tr><th>Date</th><td>{html.escape(p['date'])}</td></tr>
<tr><th>SPF / DKIM / DMARC</th><td>{p['auth']['spf']} / {p['auth']['dkim']} / {p['auth']['dmarc']}</td></tr></table>
<h2>Findings</h2><table><tr><th>Points</th><th>Indicator</th></tr>{findings}</table>
<h2>IOCs (defanged)</h2>
<h3>URLs</h3><ul>{_list(defang(u) for u in ioc['urls'])}</ul>
<h3>Suspicious domains (block / investigate)</h3><ul>{_list(defang(d) for d in ioc['domains'])}</ul>
<h3>Impersonated domains (shown as link text only, do NOT block)</h3><ul>{_list(defang(d) for d in ioc['impersonated_domains'])}</ul>
<h3>IP addresses</h3><ul>{_list(defang(i) for i in ioc['ips'])}</ul>
<h3>Email addresses</h3><ul>{_list(defang(e) for e in ioc['emails'])}</ul>
<h2>Attachments</h2><table><tr><th>File</th><th>Bytes</th><th>SHA-256</th></tr>{atts}</table>
<h2>Recommended actions</h2><ul><li>Do not click links or open attachments.</li>
<li>Block the listed domains/IPs and search mail logs for the same sender.</li>
<li>Check attachment hashes on VirusTotal.</li><li>Report to the user and reset credentials if they interacted.</li></ul>
</body></html>"""
    Path(path).write_text(doc, encoding="utf-8")
