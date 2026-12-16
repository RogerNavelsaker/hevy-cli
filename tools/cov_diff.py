#!/usr/bin/env python3
"""Fail if line coverage dropped versus the base. Usage: cov_diff.py base.json head.json"""
import json, sys

TOLERANCE = 0.1  # percentage points


def pct(path):
    return json.load(open(path))["data"][0]["totals"]["lines"]["percent"]


base, head = pct(sys.argv[1]), pct(sys.argv[2])
print(f"line coverage: base {base:.2f}% -> head {head:.2f}% ({head - base:+.2f})")
if head < base - TOLERANCE:
    sys.exit(f"coverage dropped by more than {TOLERANCE} points")
