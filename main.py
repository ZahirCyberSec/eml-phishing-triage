"""Phishing Email Investigation Toolkit - command line entry point."""
import argparse
from pathlib import Path

from pet.analyzer import analyze
from pet.report import write_html, write_json


def main():
    ap = argparse.ArgumentParser(description="Analyze suspicious .eml files.")
    ap.add_argument("target", help="an .eml file or a folder of .eml files")
    ap.add_argument("--out", default="reports", help="report output folder")
    args = ap.parse_args()

    args = ap.parse_args()

    target = Path(args.target)
    if not target.exists():
        raise SystemExit(f"File or folder not found: {target}")
    files = sorted(target.glob("*.eml")) if target.is_dir() else [target]
    if not files:
        raise SystemExit("No .eml files found.")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    for f in files:
        result = analyze(f)
        write_json(result, out / f"{f.stem}.json")
        write_html(result, out / f"{f.stem}.html")
        print(f"{f.name:28} score={result['score']:3}  {result['verdict']}")
        for pts, msg in result["findings"]:
            print(f"    +{pts:<3} {msg}")
    print(f"\nReports saved in: {out.resolve()}")


if __name__ == "__main__":
    main()
