from pathlib import Path

from pet.analyzer import analyze
from pet.ioc import base_domain, defang, extract_urls

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def test_defang():
    assert defang("http://evil.com") == "hxxp://evil[.]com"
    assert defang("a@b.com") == "a[@]b[.]com"


def test_extract_urls_strips_punctuation():
    assert extract_urls("go to http://a.com/x.") == ["http://a.com/x"]


def test_base_domain():
    assert base_domain("mail.example.co") == "example.co"


def test_phishing_sample_is_high_risk():
    r = analyze(SAMPLES / "phishing_sample.eml")
    assert r["score"] >= 60
    assert r["verdict"].startswith("HIGH")
    assert r["email"]["auth"]["spf"] == "fail"
    assert "185.220.101.45" in r["iocs"]["ips"]
    assert r["email"]["attachments"][0]["sha256"]


def test_legit_sample_is_low_risk():
    r = analyze(SAMPLES / "legit_sample.eml")
    assert r["score"] < 30
    assert r["verdict"] == "LOW RISK"
def test_domains_include_sender_and_exclude_impersonated():
    r = analyze(SAMPLES / "phishing_sample.eml")
    assert "secure-paypa1.xyz" in r["iocs"]["domains"]
    assert "www.paypal.com" not in r["iocs"]["domains"]
    assert "www.paypal.com" in r["iocs"]["impersonated_domains"]
    assert "gmail.com" not in r["iocs"]["domains"]