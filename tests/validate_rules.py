#!/usr/bin/env python3
"""
Validate every Sigma rule in this repo: parses as YAML and has the required
fields. Run in CI or before committing new rules.

    python tests/validate_rules.py
"""
import sys
import glob
import yaml

REQUIRED = ["title", "id", "description", "logsource", "detection", "level"]


def main():
    rules = glob.glob("sigma/**/*.yml", recursive=True)
    if not rules:
        print("No rules found.")
        return 1

    failures = 0
    for path in sorted(rules):
        try:
            rule = yaml.safe_load(open(path))
            missing = [f for f in REQUIRED if f not in rule]
            if missing:
                print(f"FAIL {path}: missing fields {missing}")
                failures += 1
            else:
                print(f"OK   {path}  [{rule['level']}]  {rule['title']}")
        except yaml.YAMLError as e:
            print(f"FAIL {path}: YAML error {e}")
            failures += 1

    print(f"\n{len(rules) - failures}/{len(rules)} rules valid.")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
