#!/usr/bin/env python3
"""Check Zircolite results against expected alert counts.

Fails if:
  - the results file is missing or not a Zircolite JSON list
  - the input events file is empty
  - the alert count is not the expected one.
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", help="Zircolite output JSON")
    ap.add_argument("events", help="Input events JSON")
    ap.add_argument("--expect-exact", type=int, default=None)
    ap.add_argument("--expect-max", type=int, default=None)
    args = ap.parse_args()

    with open(args.results, encoding="utf-8") as f:
        results = json.load(f)

    with open(args.events, encoding="utf-8") as f:
        events = json.load(f)

    if not isinstance(results, list):
        sys.exit("ERROR: unexpected Zircolite output format (expected JSON list)")

    total_alerts = sum(len(rule.get("matches", [])) for rule in results)

    if not isinstance(events, list) or len(events) == 0:
        sys.exit(f"ERROR: no events loaded from {args.events}")

    print(f"Input events: {len(events)}")
    print(f"Alerts triggered: {total_alerts}")

    if args.expect_exact is not None and total_alerts != args.expect_exact:
        sys.exit(
            f"ERROR: expected exactly {args.expect_exact} alerts, got {total_alerts}"
        )
    if args.expect_max is not None and total_alerts > args.expect_max:
        sys.exit(
            f"ERROR: expected at most {args.expect_max} alerts, got {total_alerts}"
        )

    print("OK")


if __name__ == "__main__":
    main()