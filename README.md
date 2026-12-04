# EML Phishing Triage

![Sample report](docs/report-screenshot.png)
![Findings](docs/report-2.png)
![IOCs](docs/report-3.png)
![Attachments and actions](docs/report-4.png)
A lightweight Python tool that helps SOC analysts triage suspicious emails.
It parses `.eml` files, extracts IOCs, scores phishing risk and writes JSON + HTML reports.
Runs on Windows, Linux and macOS. The tool itself uses only the Python standard library
(`pytest` is needed only to run the tests).

## Features
- Parses sender, recipient, Reply-To, Return-Path and the Received chain
- Reads SPF / DKIM / DMARC results from headers
- Extracts URLs, domains, IP addresses and email addresses (defanged in reports)
- Separates **suspicious domains** (safe to block) from **impersonated domains**
  (brands shown only as link text, not to be blocked)
- Calculates SHA-256 and MD5 hashes of attachments
- Rule-based risk score (0-100) with an explanation for every point
- Detects: spoofed display names, mismatched Reply-To/Return-Path, link text vs real
  destination, raw-IP links, URL shorteners, suspicious TLDs, punycode, urgency and
  credential-harvesting language, dangerous or double-extension attachments
- JSON and HTML investigation reports

## Example output
```
phishing_sample.eml   score=100  HIGH RISK - likely phishing
    +15  SPF check result: fail
    +15  DMARC check result: fail
    +15  Reply-To domain (gmail.com) differs from From domain (secure-paypa1.xyz)
    +20  URL uses a raw IP address: http://185.220.101.45/login
    +20  Link text shows www.paypal.com but goes to 185.220.101.45
    +25  Dangerous attachment type: invoice.pdf.exe
    ...
```

## Project structure
```
eml-phishing-triage/
  pet/parser.py     email parsing and attachment hashing
  pet/ioc.py        IOC extraction and defanging
  pet/scoring.py    phishing risk rules
  pet/report.py     JSON and HTML reports
  pet/analyzer.py   pipeline
  main.py           command line tool
  samples/          one phishing and one legitimate test email
  tests/            pytest tests
  docs/             screenshots
```

## Usage
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

python main.py samples                      # analyze a folder
python main.py samples\phishing_sample.eml  # analyze one file
python -m pytest                            # run the 6 tests
```
Reports are written to `reports/`.

## How to get a real .eml
- Gmail: open the email, menu (three dots), **Download message**
- Outlook: **File > Save As > .eml** (or drag the message to the desktop)

Never open attachments or click links from real phishing emails. Analyze the file only.

## Scoring
| Score | Verdict |
|---|---|
| 0-29 | LOW RISK |
| 30-59 | SUSPICIOUS - investigate |
| 60-100 | HIGH RISK - likely phishing |

The rules are simple and heuristic, so treat the score as a triage aid, not a final verdict.
Point values can be tuned in `pet/scoring.py`.

## Future improvements
- VirusTotal / AbuseIPDB enrichment (next project: IOC Enrichment Tool)
- Support for `.msg` files
- Batch CSV summary

## Disclaimer
For education and defensive security use. The sample attachment is harmless dummy text.
