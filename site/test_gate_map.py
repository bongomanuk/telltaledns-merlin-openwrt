#!/usr/bin/env python3
"""REQ: DOC-006 (ADR-313, Proposed) — the tests of the change-to-tools map (tools/gate), run with the
docs checks' tests so CI's `site` job (`python3 site/build.py --selftest`) fails when the map stops
describing the repository: a tracked file no rule matches, a crate or a deploy script no step names,
a Rust test that reads a file no [[reader]] lists, a hot-path list that differs from AGENTS.md.

The tests live in tools/gate/test_gate_for.py; this file only loads them. They need Python 3.11
(tomllib). Under an older Python the tests do NOT run: this file says so on stderr and reports one skipped
test, and FAILS instead when CI is set or GATE_FOR_REQUIRE=1 (a skip must never look like a pass).

Usage: python3 site/build.py --selftest   (or: python3 tools/gate/test_gate_for.py)
"""
import importlib.util
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("gate_for_tests", os.path.join(HERE, "..", "tools", "gate", "test_gate_for.py"))
gate_tests = importlib.util.module_from_spec(SPEC)
try:
    SPEC.loader.exec_module(gate_tests)
except ImportError as e:  # tomllib, before Python 3.11 (CI has newer); anything else is a failure
    if getattr(e, "name", None) != "tomllib":
        raise
    gate_tests = None

if gate_tests is not None:
    for _name, _obj in vars(gate_tests).items():
        if isinstance(_obj, type) and issubclass(_obj, unittest.TestCase) and _obj is not unittest.TestCase:
            globals()[_name] = _obj
else:
    NOTICE = (
        "the tests of the change-to-tools map (tools/gate/test_gate_for.py) did NOT run: this Python ({}.{}) has no tomllib "
        "(they need 3.11 or newer). Run them with python3.11 or newer before you call a change checked."
    ).format(*sys.version_info[:2])
    print("WARNING: " + NOTICE, file=sys.stderr)

    class TestGateMapNeedsPython311(unittest.TestCase):
        def test_the_gate_map_tests_ran(self):
            if os.environ.get("CI") or os.environ.get("GATE_FOR_REQUIRE") == "1":
                self.fail(NOTICE)
            self.skipTest(NOTICE)

if __name__ == "__main__":
    unittest.main(verbosity=2)
