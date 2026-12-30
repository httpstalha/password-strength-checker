"""Command-line interface.

The analysed password is only ever shown masked. Prefer the interactive
prompt (getpass) over ``--password`` so the secret stays out of shell
history and process listings.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys

from .analyzer import analyze_password
from .batch import analyze_batch
from .dataio import read_passwords_csv, write_rows_csv
from .sample import sample_rows
from .suggestions import generate_passphrase, generate_password


def _print_report(report: dict) -> None:
    print(f"Password (masked): {report['masked_password']}")
    print(f"Score: {report['score']}/4 ({report['label']})  "
          f"length={report['length']}  effective_bits={report['effective_bits']}")
    if report["patterns"]:
        kinds = ", ".join(sorted({p['kind'] for p in report['patterns']}))
        print(f"Patterns found: {kinds}")
    print("Crack time (offline fast hash / GPU): "
          + report["crack_times"]["offline_fast_hash"]["display"])
    for line in report["feedback"]:
        print(f"- {line}")
    for line in report["suggestions"]:
        print(f"* {line}")
    print(report["roman_urdu_summary"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="password-strength-checker",
                                     description="Offline pattern-aware password strength checker.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_analyze = sub.add_parser("analyze", help="Analyse one password (prompted securely by default)")
    p_analyze.add_argument("--password", default=None,
                           help="Password to analyse (prefer the prompt; flags leak into shell history)")
    p_analyze.add_argument("--user-input", action="append", default=[],
                           help="Personal token to check for (name/city/phone); repeatable")
    p_analyze.add_argument("--json", action="store_true", help="JSON output")

    p_batch = sub.add_parser("batch", help="Aggregate stats for a CSV with a password column")
    p_batch.add_argument("--input", required=True)
    p_batch.add_argument("--json", action="store_true", help="JSON output")

    p_gen = sub.add_parser("generate", help="Generate a passphrase or random password")
    p_gen.add_argument("--type", choices=["passphrase", "password"], default="passphrase")
    p_gen.add_argument("--words", type=int, default=5)
    p_gen.add_argument("--length", type=int, default=16)
    p_gen.add_argument("--json", action="store_true", help="JSON output")

    p_sample = sub.add_parser("sample", help="Write a fake sample CSV")
    p_sample.add_argument("--output", default="data/sample_passwords.csv")

    args = parser.parse_args(argv)

    if args.command == "analyze":
        password = args.password if args.password is not None else getpass.getpass("Password: ")
        if not password:
            print("Khali password diya gaya hai.", file=sys.stderr)
            return 2
        report = analyze_password(password, args.user_input or None)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_report(report)
        return 0

    if args.command == "batch":
        rows = read_passwords_csv(args.input)
        result = analyze_batch([r["password"] for r in rows])
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"Passwords analysed: {result['count']}")
            print(f"Score distribution: {result['score_distribution']}")
            print(f"Weak (score <= 1): {result['weak_percent']}%  "
                  f"Reused: {result['reused_percent']}%")
            print(f"Weakest patterns: {result['weakest_patterns']}")
        return 0

    if args.command == "generate":
        if args.type == "passphrase":
            secret = generate_passphrase(words=args.words)
        else:
            secret = generate_password(length=args.length)
        report = analyze_password(secret)
        if args.json:
            print(json.dumps({"generated": secret, "score": report["score"],
                              "effective_bits": report["effective_bits"]}, indent=2))
        else:
            print(secret)
            print(f"(score {report['score']}/4 — isay password manager mein save karein)")
        return 0

    if args.command == "sample":
        rows = sample_rows()
        write_rows_csv(args.output, rows, ["password", "category"])
        print(f"Wrote {len(rows)} fake sample rows to {args.output}")
        return 0

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
