"""Run the full analysis pipeline on one .eml file."""
from .ioc import extract_iocs
from .parser import parse_eml
from .scoring import score_email


def analyze(path):
    parsed = parse_eml(path)
    iocs = extract_iocs(parsed)
    score, verdict, findings = score_email(parsed, iocs)
    return {"email": parsed, "iocs": iocs, "score": score,
            "verdict": verdict, "findings": findings}
