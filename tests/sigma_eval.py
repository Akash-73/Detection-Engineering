#!/usr/bin/env python3
"""Minimal Sigma matcher used to unit-test the rules in this repo against sample events.

Supports what the rules here use: map and list-of-map selections, the modifiers
contains / startswith / endswith / all / re, '*' wildcards in plain values, and
conditions built from identifiers, 'and', 'or', 'not', parentheses, '1 of x*' and 'all of x*'.
Matching is case-insensitive, as in Sigma. It is a test aid, not a SIEM backend.
"""
import fnmatch
import json
import re
import sys
from pathlib import Path

import yaml


def _match_value(event_value, rule_value, modifiers):
    if event_value is None:
        return False
    ev = str(event_value)
    rv = str(rule_value)
    if "re" in modifiers:
        return re.search(rv, ev) is not None
    ev_l, rv_l = ev.lower(), rv.lower()
    if "contains" in modifiers:
        return rv_l in ev_l
    if "startswith" in modifiers:
        return ev_l.startswith(rv_l)
    if "endswith" in modifiers:
        return ev_l.endswith(rv_l)
    if "*" in rv_l or "?" in rv_l:
        return fnmatch.fnmatchcase(ev_l, rv_l)
    return ev_l == rv_l


def _match_map(event, mapping):
    for key, values in mapping.items():
        field, *mods = key.split("|")
        values = values if isinstance(values, list) else [values]
        hits = [_match_value(event.get(field), v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def _match_selection(event, selection):
    if isinstance(selection, list):
        return any(_match_map(event, m) for m in selection)
    return _match_map(event, selection)


def _tokenize(condition):
    return re.findall(r"\(|\)|[^\s()]+", condition)


class _Parser:
    def __init__(self, tokens, results):
        self.t, self.i, self.r = tokens, 0, results

    def peek(self):
        return self.t[self.i].lower() if self.i < len(self.t) else None

    def take(self):
        tok = self.t[self.i]
        self.i += 1
        return tok

    def expr(self):
        val = self.term()
        while self.peek() == "or":
            self.take()
            val = self.term() or val
        return val

    def term(self):
        val = self.factor()
        while self.peek() == "and":
            self.take()
            rhs = self.factor()
            val = val and rhs
        return val

    def factor(self):
        tok = self.peek()
        if tok == "not":
            self.take()
            return not self.factor()
        if tok == "(":
            self.take()
            val = self.expr()
            self.take()  # ')'
            return val
        if tok in ("1", "all") and self.i + 1 < len(self.t) and self.t[self.i + 1].lower() == "of":
            quant = self.take().lower()
            self.take()  # 'of'
            pattern = self.take()
            names = list(self.r) if pattern == "them" else [n for n in self.r if fnmatch.fnmatchcase(n, pattern)]
            vals = [self.r[n] for n in names]
            return any(vals) if quant == "1" else (bool(vals) and all(vals))
        return self.r[self.take()]


def rule_matches(rule, event):
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    detection.pop("timeframe", None)
    results = {name: _match_selection(event, sel) for name, sel in detection.items()}
    return _Parser(_tokenize(condition), results).expr()


def main(root):
    root = Path(root)
    rules = {}
    for path in (root / "sigma").rglob("*.yml"):
        rule = yaml.safe_load(path.read_text())
        rules[rule["id"]] = (path.name, rule)
    failures = 0
    cases = json.loads((root / "tests" / "rule_test_cases.json").read_text())
    for case in cases:
        name, rule = rules[case["rule_id"]]
        got = rule_matches(rule, case["event"])
        ok = got == case["expect"]
        failures += not ok
        print(f"{'PASS' if ok else 'FAIL'}  {name}  [{case['name']}]  expected={case['expect']} got={got}")
    print(f"\n{len(cases) - failures}/{len(cases)} test cases passed")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1] if len(sys.argv) > 1 else "."))
