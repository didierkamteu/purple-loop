#!/usr/bin/env python3
"""Run Zircolite on every test case declared in tests/manifest.json.

The manifest makes expected alert counts explicit and reviewable:
  {
    "<case>": {
      "rule": "rules/sigma/<case>.yml",
      "positive_exact": N,
      "negative_max": M
    }
  }

Fails if:
  - a Sigma rule has no test case (or a test case has no Sigma rule)
  - a rule or an events.json file is missing/empty
  - Zircolite fails
  - alert counts do not match the manifest expectations
"""
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = ROOT / "tests"
RULES_DIR = ROOT / "rules" / "sigma"
MANIFEST = TESTS_DIR / "manifest.json"
CHECK_RESULTS = ROOT / "scripts" / "check_results.py"


def fail(message):
    sys.exit(f"ERROR: {message}")


def load_manifest():
    if not MANIFEST.is_file():
        fail(f"missing manifest: {MANIFEST}")
    try:
        with MANIFEST.open(encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, json.JSONDecodeError) as exc:
        fail(f"invalid manifest {MANIFEST}: {exc}")
    if not isinstance(manifest, dict) or not manifest:
        fail("manifest must be a non-empty object")
    return manifest


def check_coverage(manifest):
    """Every Sigma rule has a case, and every case directory is declared."""
    rules = {p.stem for p in RULES_DIR.glob("*.yml")}
    case_dirs = {
        p.name
        for p in TESTS_DIR.iterdir()
        if p.is_dir()
        and (
            (p / "positive" / "events.json").is_file()
            or (p / "negative" / "events.json").is_file()
        )
    }
    cases = set(manifest)

    if rules - cases:
        fail(f"Sigma rules without a manifest entry: {sorted(rules - cases)}")
    if cases - rules:
        fail(f"manifest cases without a Sigma rule: {sorted(cases - rules)}")

    undeclared = case_dirs - cases
    if undeclared:
        fail(f"test directories without a manifest entry: {sorted(undeclared)}")


def evaluate(case, config, kind):
    event_dir = TESTS_DIR / case / kind
    events = event_dir / "events.json"
    results = event_dir / "detected_events.json"
    rule = ROOT / config["rule"]

    if not rule.is_file():
        fail(f"[{case}/{kind}] missing rule: {rule}")
    if not events.is_file():
        fail(f"[{case}/{kind}] missing events: {events}")

    with events.open(encoding="utf-8") as f:
        try:
            loaded = json.load(f)
        except json.JSONDecodeError as exc:
            fail(f"[{case}/{kind}] invalid JSON in {events}: {exc}")
    if not isinstance(loaded, list) or not loaded:
        fail(f"[{case}/{kind}] {events} must be a non-empty JSON array")

    # Remove any previous result so a stale file can never make a run pass.
    if results.exists():
        results.unlink()

    rel_rule = os.path.relpath(rule, event_dir)
    print(f"[{case}/{kind}] Zircolite --ruleset {rel_rule} --events events.json")
    try:
        subprocess.run(
            ["Zircolite", "--ruleset", rel_rule, "--events", "events.json"],
            cwd=event_dir,
            check=True,
        )
    except FileNotFoundError:
        fail("Zircolite executable not found (see CI for pinned version 4.11.0)")
    except subprocess.CalledProcessError as exc:
        fail(f"[{case}/{kind}] Zircolite failed with exit code {exc.returncode}")

    option, expected = (
        ("--expect-exact", config["positive_exact"])
        if kind == "positive"
        else ("--expect-max", config["negative_max"])
    )
    try:
        subprocess.run(
            [
                sys.executable, str(CHECK_RESULTS),
                str(results), "events.json",
                option, str(expected),
            ],
            cwd=event_dir,
            check=True,
        )
    except subprocess.CalledProcessError:
        fail(f"[{case}/{kind}] alert count check failed ({option} {expected})")
    print(f"[{case}/{kind}] OK (expected {option} {expected})")


def main():
    manifest = load_manifest()
    check_coverage(manifest)
    for case, config in manifest.items():
        for required in ("rule", "positive_exact", "negative_max"):
            if required not in config:
                fail(f"[{case}] missing manifest key: {required}")
        for kind in ("positive", "negative"):
            evaluate(case, config, kind)
    print(f"All {len(manifest)} case(s) passed")


if __name__ == "__main__":
    main()
