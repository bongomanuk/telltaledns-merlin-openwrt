#!/usr/bin/env python3
"""REQ: DOC-006 (ADR-313, Proposed) — the tests of the change-to-tools map (tools/gate), run with the
docs checks' tests so CI's `site` job (`python3 site/build.py --selftest`) fails when the map stops
describing the repository: a tracked file no rule matches, a crate or a deploy script no step names,
a Rust test that reads a file no [[reader]] lists, a hot-path list that differs from AGENTS.md.

The tests live in tools/gate/test_gate_for.py; this file only loads them. Needs Python 3.11 (tomllib).

Usage: python3 site/build.py --selftest   (or: python3 tools/gate/test_gate_for.py)
"""
import importlib.util
import os
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("gate_for_tests", os.path.join(HERE, "..", "tools", "gate", "test_gate_for.py"))
gate_tests = importlib.util.module_from_spec(SPEC)
try:
    SPEC.loader.exec_module(gate_tests)
except ModuleNotFoundError as e:  # tomllib, before Python 3.11 (CI has newer); anything else is a failure
    if e.name != "tomllib":
        raise
    gate_tests = None

if gate_tests is not None:
    for _name, _obj in vars(gate_tests).items():
        if isinstance(_obj, type) and issubclass(_obj, unittest.TestCase) and _obj is not unittest.TestCase:
            globals()[_name] = _obj

if __name__ == "__main__":
    unittest.main(verbosity=2)
