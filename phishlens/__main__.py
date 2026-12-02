"""Command line.

  python -m phishlens check mail.eml [--json out.json] [--html out.html]
  python -m phishlens batch samples/              one line per email
  python -m phishlens evaluate samples/           compare with samples/labels.json
"""
import argparse
import json
import sys
from pathlib import Path

from . import report
from .parse import parse
from .score import analyse


def run_file(path):
    email = parse(Path(path).read_bytes())
    return (email, *analyse(email))


def cmd_check(args):
    email, score, verdict, findings = run_file(args.file)
    name = Path(args.file).name
    print(report.terminal(name, email, score, verdict, findings))
    if args.json:
        Path(args.json).write_text(report.to_json(name, email, score, verdict, findings))
    if args.html:
        Path(args.html).write_text(report.html(name, email, score, verdict, findings))
    return 1 if verdict == "Phishing" else 0


def cmd_batch(args):
    files = sorted(Path(args.folder).glob("*.eml"))
    print(f"{'FILE':<38}{'SCORE':>6}  {'VERDICT':<11}TOP FINDING")
    for f in files:
        _, score, verdict, findings = run_file(f)
        print(f"{f.name:<38}{score:>6}  {verdict:<11}{findings[0].title if findings else '-'}")
    return 0


def cmd_evaluate(args):
    """Phishing is the positive class. 'Suspicious' counts as flagged for phishing
    samples and as a false alarm for legitimate ones."""
    folder = Path(args.folder)
    labels = json.loads((folder / "labels.json").read_text())
    tp = fp = tn = fn = 0
    wrong = []
    for name, label in sorted(labels.items()):
        _, score, verdict, _ = run_file(folder / name)
        flagged = verdict != "Safe"
        if label == "phishing":
            tp += flagged
            fn += not flagged
        else:
            fp += flagged
            tn += not flagged
        if (label == "phishing") != flagged:
            wrong.append(f"  {name}: labelled {label}, got {verdict} ({score})")
        print(f"  {name:<38} {label:<11} -> {verdict:<11} {score:>3}")
    print(f"\n                 predicted phishing   predicted safe\n"
          f"actual phishing  {tp:>10} (TP)      {fn:>8} (FN)\n"
          f"actual safe      {fp:>10} (FP)      {tn:>8} (TN)\n")
    print(f"accuracy {tp + tn}/{len(labels)}")
    if wrong:
        print("misclassified:\n" + "\n".join(wrong))
    return 0 if not wrong else 1


def main(argv=None):
    ap = argparse.ArgumentParser(prog="phishlens", description="Check emails for signs of phishing, offline.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check", help="analyse one .eml file")
    p.add_argument("file")
    p.add_argument("--json")
    p.add_argument("--html")
    sub.add_parser("batch", help="summary table for a folder of .eml files").add_argument("folder")
    sub.add_parser("evaluate", help="confusion table against labels.json").add_argument("folder")
    args = ap.parse_args(argv)
    return {"check": cmd_check, "batch": cmd_batch, "evaluate": cmd_evaluate}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
