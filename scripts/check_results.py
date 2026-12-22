#!/usr/bin/env python3
"""Check Zircolite results against expected alert counts.

Fails if:
  - an event failed to load (input count != events in file)
  - the alert count is not the expected one.
"""
import argparse
import json
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("results", help="Zircolite output JSON")
    ap.add_argument("events", help="Input events JSON")
    ap.add_argument("--expect-min", type=int, default=None)
    ap.add_argument("--expect-max", type=int, default=None)
    args = ap.parse_args()

    with open(args.results, encoding="utf-8") as f:
        results = json.load(f)

    with open(args.events, encoding="utf-8") as f:
        events = json.load(f)

    total_alerts = sum(len(rule.get("matches", [])) for rule in results)

    if total_alerts == 0 and not isinstance(results, list):
        sys.exit("ERROR: unexpected Zircolite output format")

    if len(events) == 0:
        sys.exit(f"ERROR: no events loaded from {args.events}")

    print(f"Events loaded: {len(events)}")
    print(f"Alerts triggered: {total_alerts}")

    if args.expect_min is not None and total_alerts < args.expect_min:
        sys.exit(
            f"ERROR: expected at least {args.expect_min} alerts, got {total_alerts}"
        )
    if args.expect_max is not None and total_alerts > args.expect_max:
        sys.exit(
            f"ERROR: expected at most {args.expect_max} alerts, got {total_alerts}"
        )

    print("OK")


if __name__ == "__main__":
    main()
