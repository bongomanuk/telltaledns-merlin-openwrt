#!/usr/bin/env python3
"""REQ: DOC-006 (ADR-314) — tests for tools/gate/gate_for.py and for the map it reads.

Two kinds. The map tests read the real repository and fail when `tools/gate/map.toml` no longer
describes it: a tracked file no rule matches, a crate without an entry, a deploy script or a bench
test no step runs, a Rust test that reads a file no [[reader]] lists, a hot-path list that differs
from AGENTS.md. The mapping tests give `make_plan` lists of changed files and check the plan: the
kinds of change the strategy names (docs only, UI only, one crate, a dependency bump, DNSSEC, the
cluster, a config field, an API route, a metric, a security fix) and the fail-safe (an unmapped file is
the full gate). Standard library only; needs Python 3.11 and git.

Usage: python3 -I tools/gate/test_gate_for.py   (or: python3 site/build.py --selftest, which runs it)
Set GATE_FOR_CARGO=1 to also compare the crate graph with `cargo metadata` (needs the pinned toolchain).
"""
import contextlib
import functools
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.dont_write_bytecode = True
import gate_for as g  # noqa: E402

ROOT = g.ROOT
CFG = g.load_map()
GRAPH = g.Graph.from_repo()
RULES = g.Rules(CFG)


def read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as f:
        return f.read()


MIN_TRACKED = 500  # a checkout has about 1,300; a shallow or empty `git ls-files` must fail, not pass vacuously


def sane_tracked(paths):
    """The tracked files, or an AssertionError when the list is too short to prove anything."""
    if len(paths) < MIN_TRACKED:
        raise AssertionError(f"git ls-files gave {len(paths)} files (fewer than {MIN_TRACKED}): a shallow or broken checkout cannot prove the map is complete")
    return paths


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return sane_tracked([p for p in out.split("\0") if p and os.path.exists(os.path.join(ROOT, p))])


def is_checkout(root=ROOT):
    return os.path.exists(os.path.join(root, ".git"))


NO_CHECKOUT = ("not a git checkout: there is no list of tracked files and no HEAD, so what needs them was NOT checked "
               "here; run `python3 tools/gate/test_gate_for.py` in a checkout")


def needs_checkout(test, root=ROOT):
    """A source tree without .git (the copy a build machine is sent, a source archive) cannot run a test that asks
    git about this repository. It is skipped there and says so; where CI is set or GATE_FOR_REQUIRE=1 it fails
    instead: a skip must never look like a pass."""
    if is_checkout(root):
        return test

    @functools.wraps(test)
    def without(self):
        if os.environ.get("CI") or os.environ.get("GATE_FOR_REQUIRE") == "1":
            self.fail(NO_CHECKOUT)
        self.skipTest(NO_CHECKOUT)

    return without


if not is_checkout():
    print("WARNING: tools/gate tests: " + NO_CHECKOUT, file=sys.stderr)


def plan(files, **kw):
    return g.make_plan(files, CFG, GRAPH, RULES, **kw)


def source_tree(tmp, git=False):
    """Make `tmp` what an emitted script looks for, a source tree, with or without .git."""
    os.makedirs(os.path.join(tmp, "tools", "gate"), exist_ok=True)
    with open(os.path.join(tmp, "tools", "gate", "map.toml"), "w", encoding="utf-8") as f:
        f.write("# a stand-in\n")
    if git:
        os.makedirs(os.path.join(tmp, ".git"), exist_ok=True)


def ids(p, level="R"):
    return [s.id for s in p.ordered(level)]


def cmds(p, level="R"):
    return {s.id: p.command(s) for s in p.ordered(level)}


class TestOutsideACheckout(unittest.TestCase):
    def outcome(self, root, env):
        class One(unittest.TestCase):
            def test_one(self):
                pass

        One.test_one = needs_checkout(One.test_one, root)
        result = unittest.TestResult()
        with mock.patch.dict(os.environ, env):
            for name in ("CI", "GATE_FOR_REQUIRE"):
                if name not in env:
                    os.environ.pop(name, None)
            One("test_one").run(result)
        return result

    def test_without_git_it_skips_and_in_ci_it_fails(self):
        with tempfile.TemporaryDirectory() as tree:
            skipped = self.outcome(tree, {})
            self.assertEqual((len(skipped.skipped), len(skipped.failures)), (1, 0))
            self.assertIn("NOT checked", skipped.skipped[0][1])
            for env in ({"CI": "true"}, {"GATE_FOR_REQUIRE": "1"}):
                failed = self.outcome(tree, env)
                self.assertEqual((len(failed.skipped), len(failed.failures)), (0, 1), env)
            # a worktree's .git is a file
            with open(os.path.join(tree, ".git"), "w", encoding="utf-8") as f:
                f.write("gitdir: elsewhere\n")
            ran = self.outcome(tree, {"CI": "true"})
            self.assertEqual((ran.testsRun, len(ran.skipped), len(ran.failures)), (1, 0, 0))


class TestGlobs(unittest.TestCase):
    def test_star_stays_in_a_segment_and_double_star_crosses(self):
        self.assertTrue(g.glob_match("crates/*/Cargo.toml", "crates/telltale-api/Cargo.toml"))
        self.assertFalse(g.glob_match("crates/*/Cargo.toml", "crates/telltale-api/src/Cargo.toml"))
        self.assertTrue(g.glob_match("docs/**", "docs/running/blocking.md"))
        self.assertTrue(g.glob_match("a/**/b", "a/b"))
        self.assertTrue(g.glob_match("a/**/b", "a/x/y/b"))
        self.assertFalse(g.glob_match("deploy/*-e2e.sh", "deploy/cluster/e2e.sh"))

    def test_test_only_files(self):
        for p in [
            "crates/telltale-net/tests/udp.rs",
            "crates/telltale/src/federated_guard_tests.rs",
            "crates/telltale/src/updates/tests.rs",
            "crates/telltale-net/testdata/x.pem",
            "crates/telltale-proto/benches/hot_path.rs",
            "crates/telltale-store/examples/client_sets.rs",
        ]:
            self.assertTrue(g.is_test_only(p), p)
        for p in ["crates/telltale-net/src/udp.rs", "crates/telltale/src/settings_file_golden.toml", "crates/telltale-api/build.rs"]:
            self.assertFalse(g.is_test_only(p), p)
        self.assertTrue(g.is_crate_src("crates/telltale-api/build.rs"))
        self.assertFalse(g.is_crate_src("crates/telltale-api/tests/x.rs"))

    def test_the_graph_is_closed_over_dependents(self):
        self.assertEqual(
            GRAPH.reverse_closure({"telltale-proto"}),
            {"telltale-proto", "telltale-cache", "telltale-cluster", "telltale-filter", "telltale-net", "telltale-policy", "telltale-recursor", "telltale-upstream", "telltale"},
            "everything on the query path depends on proto",
        )
        self.assertEqual(GRAPH.reverse_closure({"telltale"}), {"telltale"})
        self.assertEqual(
            GRAPH.reverse_closure({"telltale-config"}),
            {"telltale-config", "telltale-api", "telltale-filter", "telltale-policy", "telltale-support", "telltale-upstream", "telltale"},
        )
        self.assertEqual(GRAPH.reverse_closure({"telltale-recursor"}), {"telltale-recursor", "telltale-upstream", "telltale"})
        self.assertEqual(GRAPH.reverse_closure({"nope"}), set())


class TestTheMapIsHonest(unittest.TestCase):
    """Fail when the map stops describing the repository."""

    @needs_checkout
    def test_every_tracked_file_is_matched_by_a_rule(self):
        unmapped = [p for p in tracked() if RULES.classify(p) is None]
        self.assertEqual(unmapped, [], "add a rule to tools/gate/map.toml for these paths (an unmapped path is the full gate)")

    def test_every_crate_directory_is_a_workspace_crate_with_an_entry(self):
        dirs = sorted(d for d in os.listdir(os.path.join(ROOT, "crates")) if os.path.isfile(os.path.join(ROOT, "crates", d, "Cargo.toml")))
        self.assertEqual(sorted(GRAPH.names), dirs, "a crate's directory is its package name")
        self.assertEqual(sorted(CFG["crate"]), dirs, "every crate needs a [crate.<name>] entry in the map, and no entry may name a crate that is gone")

    def test_a_workspace_member_not_in_the_graph_is_found_in_cargo_toml(self):
        with open(os.path.join(ROOT, "Cargo.toml"), "rb") as f:
            members = g.tomllib.load(f)["workspace"]["members"]
        self.assertEqual(members, ["crates/*"], "a member outside crates/ needs the map and the graph taught about it")

    @unittest.skipUnless(os.environ.get("GATE_FOR_CARGO") == "1" and shutil.which("cargo"), "set GATE_FOR_CARGO=1 (needs cargo and the pinned toolchain)")
    def test_the_graph_agrees_with_cargo_metadata(self):
        out = subprocess.run(["cargo", "metadata", "--offline", "--format-version", "1"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
        meta = json.loads(out)
        ours = {m["name"] for m in meta["packages"] if m["id"] in meta["workspace_members"]}
        self.assertEqual(ours, GRAPH.names)
        by_id = {p["id"]: p["name"] for p in meta["packages"]}
        for node in meta["resolve"]["nodes"]:
            name = by_id[node["id"]]
            if name not in GRAPH.names:
                continue
            theirs = {by_id[d["pkg"]] for d in node["deps"] if by_id[d["pkg"]] in GRAPH.names}
            self.assertEqual(theirs, GRAPH.deps[name], name)

    def test_the_hot_path_list_is_the_one_in_agents_md_and_contributing(self):
        hot = sorted(CFG["policy"]["hot_path_crates"])
        agents = read("AGENTS.md")
        m = re.search(r"Run `make bench-smoke` before finishing any task that touches ([^.]*)\.", agents)
        self.assertTrue(m, "AGENTS.md rule 4 changed its wording: update this test and the map together")
        self.assertEqual(sorted(re.findall(r"telltale-[a-z]+", m.group(1))), hot, "AGENTS.md rule 4 and the map's hot_path_crates differ")
        contributing = read("CONTRIBUTING.md")
        m = re.search(r"If you change ([^$]*?),\s+run\s+`make bench-smoke`", contributing)
        self.assertTrue(m, "CONTRIBUTING.md changed the sentence about make bench-smoke")
        self.assertEqual(sorted(re.findall(r"telltale-[a-z]+", m.group(1))), hot, "CONTRIBUTING.md and the map's hot_path_crates differ")
        self.assertLessEqual(set(hot), GRAPH.names)

    def test_every_step_a_rule_names_exists_and_every_step_is_used(self):
        steps = set(CFG["step"])
        used = set()
        for r in CFG["rule"]:
            used |= set(r.get("r", [])) | set(r.get("a", []))
        for c in CFG["crate"].values():
            used |= set(c.get("r", [])) | set(c.get("a", []))
        used |= set(CFG["policy"]["always"]) | set(CFG["policy"]["src_steps"])
        used |= {s for s, d in CFG["step"].items() if d.get("full") or "fast" in d}
        used |= {r for d in CFG["step"].values() for r in d.get("requires", [])}
        used |= {"clippy", "test", "bench-smoke", "deny"} | {s for s in steps if s.startswith("guard-")}
        self.assertEqual(sorted(used - steps), [], "a rule names a step that is not defined")
        self.assertEqual(sorted(steps - used), [], "a step nothing selects, no gate runs and no step requires")
        for sid, d in CFG["step"].items():
            self.assertIn(d["tier"], g.TIERS, sid)
            self.assertTrue(d.get("why"), f"{sid} says why it exists")
            self.assertTrue(d.get("cmd"), sid)

    @needs_checkout
    def test_every_end_to_end_and_render_test_script_is_run_by_a_step_or_left_to_ci(self):
        commands = " ".join(d["cmd"] for d in CFG["step"].values())
        left = " ".join(CFG_CI_TEXT)
        scripts = [
            p for p in tracked()
            if re.search(r"(^deploy/.*-e2e\.sh$)|(^deploy/.*/e2e\.sh$)|(^deploy/.*-test\.sh$)|(^deploy/helm/.*-test\.sh$)", p)
        ]
        self.assertTrue(len(scripts) > 20, scripts)
        missing = []
        for p in scripts:
            base = os.path.basename(p)
            stem = base[:-3]
            named = p in commands or (p.startswith("deploy/helm/") and stem in commands and "deploy/helm/$t.sh" in commands) or (p in left)
            if not named:
                missing.append(p)
        self.assertEqual(missing, [], "no step runs these scripts and no rule says CI does")

    def test_every_script_the_ci_workflow_runs_is_in_a_step_or_left_to_ci(self):
        ci = read(".github", "workflows", "ci.yml")
        commands = " ".join(d["cmd"] for d in CFG["step"].values())
        left = " ".join(CFG_CI_TEXT)
        runs = set(re.findall(r"(?:bash|python3|sh)\s+((?:deploy|spec|site|docs|bench)/[\w./-]+\.(?:sh|py))", ci))
        self.assertTrue(len(runs) > 25, runs)
        helm_loop = "deploy/helm/$t.sh"
        missing = []
        for p in sorted(runs):
            stem = os.path.basename(p)[:-3]
            if p in commands or p in left:
                continue
            if p.startswith("deploy/helm/") and stem in commands and helm_loop in commands:
                continue
            if p.startswith("site/") or p.startswith("docs/") or p.startswith("spec/"):
                if p in commands:
                    continue
            missing.append(p)
        self.assertEqual(missing, [], "a script CI runs that neither the full gate nor a ci note in the map names")

    @needs_checkout
    def test_every_bench_python_test_is_in_a_step(self):
        commands = " ".join(d["cmd"] for d in CFG["step"].values())
        tests = [p for p in tracked() if re.match(r"^bench/test_[a-z_]+\.py$", p)]
        self.assertTrue(tests)
        self.assertEqual([p for p in tests if p not in commands], [], "nothing in CI runs these: a step must")

    def test_the_hidden_readers_are_all_listed(self):
        reads = g.scan_reads(ROOT)
        self.assertTrue(len(reads) > 40, "the scan found almost nothing: it is broken")
        self.assertEqual(g.unexplained_reads(CFG, reads, GRAPH, RULES), [], "add a [[reader]] to the map for each read")

    def test_every_reader_names_a_crate_and_a_file_that_exist(self):
        for rd in CFG["reader"]:
            for e in rd["tests"]:
                self.assertIn(e["crate"], GRAPH.names)
                if "test" in e:
                    self.assertTrue(os.path.exists(os.path.join(ROOT, "crates", e["crate"], "tests", e["test"] + ".rs")), e)
            for pattern in rd["globs"]:
                if "*" not in pattern:
                    self.assertTrue(os.path.exists(os.path.join(ROOT, pattern)), f"{pattern} is gone: update the reader")

    def test_the_scan_notices_a_new_read(self):
        # A copy of the repository's crates/ with a test that reads a file the map does not know.
        with tempfile.TemporaryDirectory() as tmp:
            os.makedirs(os.path.join(tmp, "crates", "telltale-cache", "src"))
            with open(os.path.join(tmp, "crates", "telltale-cache", "src", "x.rs"), "w") as f:
                f.write('const A: &str = include_str!("../../../docs/new-file.md");\n'
                        'fn p() { let _ = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../presets/other.toml"); }\n')
            reads = g.scan_reads(tmp)
            self.assertEqual(sorted(r["target"] for r in reads), ["docs/new-file.md", "presets/other.toml"])
            self.assertEqual(len(g.unexplained_reads(CFG, reads, GRAPH, RULES)), 2)

    @needs_checkout
    def test_removing_a_rule_makes_the_completeness_check_fail(self):
        mutated = dict(CFG)
        mutated["rule"] = [r for r in CFG["rule"] if r["id"] != "presets"]
        rules = g.Rules(mutated)
        self.assertTrue([p for p in tracked() if p.startswith("presets/") and rules.classify(p) is None])

    def test_the_policy_matches_the_documents(self):
        self.assertIs(CFG["policy"]["release_narrowed"], False, "the release and CI are never narrowed (ADR-314)")
        self.assertEqual(CFG["policy"]["base"], "origin/main")
        ci = read(".github", "workflows", "ci.yml")
        flags = re.search(r"RUSTFLAGS:\s*(.+)", ci).group(1).strip()
        self.assertEqual(CFG["policy"]["rustflags"], flags, "gate scripts build with the flags CI builds with")
        for sid in ("fmt", "clippy-ws", "test-ws", "deny"):
            self.assertTrue(CFG["step"][sid].get("full"), sid)
        for make_target, sid in (("fmt", "fmt"), ("clippy", "clippy-ws"), ("test", "test-ws"), ("deny", "deny")):
            self.assertEqual(CFG["step"][sid]["cmd"], f"make {make_target}", "reuse the Makefile's targets")
        mk = read("Makefile")
        self.assertIn("cargo clippy --workspace --all-targets -- -D warnings", mk)

    def test_gate_fast_steps_start_cheap_and_run_clippy_first_after_tier_zero(self):
        # 5 of the 11 red gates of the 2026-12-21 batch were clippy: it comes before everything that compiles tests.
        fast = [s for s, _, _ in g.fast_steps(CFG)]
        self.assertEqual(fast[0], "fmt")
        t0_end = max(fast.index(s) for s in CFG["policy"]["always"] + ["lock-sync", "trace"] if s in fast)
        self.assertEqual(fast[t0_end + 1], "clippy-ws", "clippy is the first step after tier 0")
        for guard in ("guard-clu004", "guard-unsafe", "guard-storage", "guard-crypto"):
            self.assertLess(fast.index("clippy-ws"), fast.index(guard))
        self.assertLess(fast.index("ui-install"), fast.index("ui-i18n"))
        t0 = [s for s, _, _ in g.fast_steps(CFG, "T0")]
        self.assertNotIn("clippy-ws", t0)
        self.assertNotIn("guard-clu004", t0)


CFG_CI_TEXT = list(CFG["ci_only"])


class TestMapping(unittest.TestCase):
    """What a plan holds for each kind of change."""

    def test_the_always_set_is_exactly_the_tier_zero_checks(self):
        # Written out here: a check dropped from policy.always must fail a test, not be followed by the plan
        # (a mutation that removed gate-map survived the tests that compared the plan with the map's own list).
        expected = ["fmt", "gate-map", "grafana", "unraid", "bump-test", "docs-index", "site-check", "site-selftest", "trace"]
        self.assertEqual(CFG["policy"]["always"], expected)
        for files in (["docs/running/blocking.md"], ["crates/telltale-support/src/package.rs"], ["ui/src/pages/Health.svelte"], ["deploy/helm/telltale/values.yaml"]):
            p = plan(files)
            self.assertTrue(set(expected) <= set(ids(p)), files)

    def test_a_fuzz_target_requires_the_fuzz_check(self):
        p = plan(["fuzz/fuzz_targets/parse_query.rs"])
        self.assertEqual(p.mode, "narrow")
        self.assertIn("fuzz-check", ids(p))
        self.assertIn("fuzz-targeted", ids(p, "A"))

    def test_the_locale_budget_step_is_required_for_a_locale_file(self):
        # `npm run build` (in ui-static) enforces 96 KiB per language and 400 KiB together (ui/scripts/postbuild.mjs).
        p = plan(["ui/src/locales/fr-FR.json"])
        self.assertIn("ui-static", ids(p))
        self.assertIn("ui-i18n", ids(p))
        self.assertNotIn("ui-e2e", ids(p))
        self.assertIn("npm run build", p.step_def("ui-static")["cmd"])

    def test_the_help_files_run_the_ui_i18n_and_static_checks(self):
        # The UI imports topics.json and ships each translation (ADR-333): docs/ is not documentation only here.
        for path in ("docs/help/topics.json", "docs/help/fr-FR.json"):
            p = plan([path])
            self.assertEqual(p.mode, "narrow", path)
            self.assertIn("ui-i18n", ids(p), path)
            self.assertIn("ui-static", ids(p), path)
            self.assertNotIn("ui-e2e", ids(p), path)
            self.assertIn("ui-e2e-i18n", ids(p, "A"), path)

    def test_docs_only_is_tier_zero(self):
        p = plan(["docs/running/blocking.md"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(ids(p), CFG["policy"]["always"])
        self.assertEqual(p.test_set, [])
        self.assertEqual(ids(p, "A"), [])

    def test_a_docs_file_a_rust_test_reads_selects_that_test(self):
        p = plan(["docs/running/monitoring.md"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(cmds(p)["reader:telltale:alerts"], "cargo test -p telltale alerts")
        self.assertNotIn("clippy", ids(p))
        p = plan(["docs/running/web-ui-api-and-agents.md"])
        self.assertEqual(
            {c for i, c in cmds(p).items() if i.startswith("reader:")},
            {"cargo test -p telltale alerts", "cargo test -p telltale health", "cargo test -p telltale-api token_scopes"},
        )

    def test_the_adr_file_selects_the_config_bounds_test(self):
        p = plan(["spec/11-decisions.md"])
        self.assertEqual(cmds(p)["reader:telltale-config:bounds"], "cargo test -p telltale-config --test bounds")

    def test_ui_only(self):
        p = plan(["ui/src/pages/Health.svelte"])
        self.assertEqual(p.mode, "narrow")
        for want in ("ui-install", "ui-static", "binary", "ui-e2e", "size-proxy"):
            self.assertIn(want, ids(p))
        self.assertNotIn("test", ids(p))
        self.assertNotIn("clippy", ids(p))
        self.assertLess(ids(p).index("ui-static"), ids(p).index("binary"))
        self.assertLess(ids(p).index("binary"), ids(p).index("ui-e2e"))

    def test_ui_locale_only_runs_the_i18n_check(self):
        p = plan(["ui/src/locales/fr-FR.json"])
        self.assertIn("ui-i18n", ids(p))
        self.assertNotIn("ui-e2e", ids(p))
        self.assertIn("ui-e2e-i18n", ids(p, "A"))

    def test_a_ui_file_a_rust_test_reads_selects_that_test_too(self):
        p = plan(["ui/src/pages/Alerts.svelte"])
        self.assertIn("reader:telltale:alerts", ids(p))
        self.assertIn("ui-e2e", ids(p))
        p = plan(["ui/src/App.svelte"])
        self.assertIn("reader:telltale-api:health_overview", ids(p))

    def test_the_whole_suite_and_a_named_step_cover_what_they_run(self):
        p = plan(["ui/src/pages/Health.svelte", "ui/tests/e2e/12-health-overview.spec.ts", "crates/telltale-api/src/routes.rs", "deploy/ctl-e2e.sh"])
        self.assertIn("ui-e2e", ids(p))
        self.assertNotIn("ui-e2e-specs", ids(p), "the whole suite runs the spec")
        self.assertIn("e2e-ctl", ids(p))
        self.assertNotIn("e2e-changed", ids(p), "e2e-ctl is that script")
        p = plan(["deploy/ctl-e2e.sh", "deploy/sinks-e2e.sh"])
        self.assertIn("deploy/sinks-e2e.sh", cmds(p)["e2e-changed"])
        self.assertIn("deploy/ctl-e2e.sh", cmds(p)["e2e-changed"], "no named step is required here: run the script itself")

    def test_a_changed_playwright_spec_runs_that_spec(self):
        p = plan(["ui/tests/e2e/12-health-overview.spec.ts"])
        self.assertIn("12-health-overview.spec.ts", cmds(p)["ui-e2e-specs"])
        self.assertNotIn("test", ids(p))

    def test_one_crate_no_hot_path(self):
        p = plan(["crates/telltale-support/src/package.rs"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.direct, ["telltale-support"])
        self.assertEqual(p.test_set, ["telltale", "telltale-support"])
        self.assertEqual(cmds(p)["clippy"], "cargo clippy -p telltale -p telltale-support --all-targets -- -D warnings")
        self.assertEqual(cmds(p)["test"], "cargo test -p telltale -p telltale-support")
        self.assertNotIn("bench-smoke", ids(p))
        self.assertIn("size-proxy", ids(p))
        # the guards run inside the tests of the binary crate; the crypto guard reads every crate
        self.assertEqual([i for i in ids(p) if i.startswith("guard-")], ["guard-crypto"])

    def test_a_change_to_the_binary_crate_alone(self):
        p = plan(["crates/telltale/src/settings.rs"])
        self.assertEqual(p.test_set, ["telltale"])
        self.assertEqual(p.mode, "narrow")
        self.assertIn("guard-crypto", ids(p))
        self.assertNotIn("guard-clu004", ids(p), "it runs in the tests of telltale")

    def test_a_test_only_change_does_not_reach_the_reverse_dependencies_but_runs_the_guards(self):
        p = plan(["crates/telltale-recursor/tests/wildcard.rs"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.test_set, ["telltale-recursor"])
        self.assertTrue({"guard-clu004", "guard-unsafe", "guard-storage", "guard-crypto"} <= set(ids(p)))
        self.assertNotIn("size-proxy", ids(p))

    def test_every_rust_source_change_runs_the_guards_by_name(self):
        p = plan(["crates/telltale-cluster/src/wire.rs"])
        self.assertIn("guard-crypto", ids(p))
        p = plan(["crates/telltale-cluster/tests/sim.rs"])
        self.assertTrue({"guard-clu004", "guard-unsafe", "guard-storage", "guard-crypto"} <= set(ids(p)))

    def test_dependency_bump_is_the_full_gate(self):
        for files in (["Cargo.lock"], ["Cargo.toml"], ["crates/telltale-api/Cargo.toml"], ["fuzz/Cargo.lock"], ["deny.toml"], ["rust-toolchain.toml"]):
            p = plan(files)
            self.assertEqual(p.mode, "full", files)
            self.assertEqual({e["rule"] for e in p.escalations}, {"manifests"})
            for want in ("clippy-ws", "test-ws", "deny", "fuzz-check", "feature-dhat", "ui-e2e", "e2e-cluster", "size-proxy"):
                self.assertIn(want, ids(p), (files, want))

    def test_recursor_dnssec_change(self):
        p = plan(["crates/telltale-recursor/src/proof.rs", "crates/telltale-recursor/tests/wildcard.rs"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.test_set, ["telltale", "telltale-recursor", "telltale-upstream"])
        self.assertIn("dnssec-noprefetch", ids(p))
        self.assertIn("fuzz-targeted", ids(p, "A"))
        self.assertNotIn("bench-smoke", ids(p), "telltale-recursor is not on rule 4's list")
        self.assertNotIn("ui-e2e", ids(p))

    def test_dnssec_change_in_the_upstream_crate_escalates_by_default(self):
        files = ["crates/telltale-recursor/src/proof.rs", "crates/telltale-upstream/src/validator.rs"]
        p = plan(files)
        self.assertEqual(p.mode, "full")
        self.assertEqual({e["rule"] for e in p.escalations}, {"hot-path"})
        self.assertIn("bench-smoke", ids(p))
        # with the escalation off, the narrow plan is what the strategy describes
        q = plan(files, hot_path="off")
        self.assertEqual(q.mode, "narrow")
        self.assertEqual(q.test_set, ["telltale", "telltale-recursor", "telltale-upstream"])
        self.assertTrue({"dnssec-noprefetch", "bench-smoke"} <= set(ids(q)))

    def test_hot_path_modes(self):
        test_only = ["crates/telltale-net/tests/udp.rs"]
        self.assertEqual(plan(test_only).mode, "narrow")
        self.assertIn("bench-smoke", ids(plan(test_only)))
        for path in ("crates/telltale-cache/tests/x.rs", "crates/telltale-upstream/tests/router.rs", "crates/telltale-filter/benches/x.rs"):
            p = plan([path])
            self.assertEqual(p.mode, "narrow", path)
            self.assertIn("bench-smoke", ids(p), path)
        self.assertNotIn("bench-smoke", ids(plan(["crates/telltale-recursor/tests/wildcard.rs"])), "not on rule 4's list")
        self.assertEqual(plan(test_only, hot_path="any").mode, "full")
        self.assertEqual(plan(["crates/telltale-net/src/udp.rs"], hot_path="off").mode, "narrow")
        for c in CFG["policy"]["hot_path_crates"]:
            p = plan([f"crates/{c}/src/lib.rs"])
            self.assertEqual(p.mode, "full", c)
            self.assertIn("bench-smoke", ids(p), c)

    def test_shared_crate_and_many_crates_escalate(self):
        p = plan(["crates/telltale-proto/tests/wire.rs"])
        self.assertEqual(p.mode, "full")
        self.assertIn("shared-crate", {e["rule"] for e in p.escalations})
        p = plan([f"crates/{c}/src/lib.rs" for c in ("telltale-api", "telltale-store", "telltale-support", "telltale-git")])
        self.assertEqual(p.mode, "full")
        self.assertIn("many-crates", {e["rule"] for e in p.escalations})
        p = plan([f"crates/{c}/src/lib.rs" for c in ("telltale-api", "telltale-store", "telltale-support")])
        self.assertEqual(p.mode, "narrow")

    def test_cluster_change(self):
        p = plan(["crates/telltale-cluster/src/election.rs"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.test_set, ["telltale", "telltale-cluster"])
        for want in ("election-sim", "e2e-cluster", "e2e-cluster-failover", "guard-crypto"):
            self.assertIn(want, ids(p))
        self.assertIn("e2e-cluster-rotate", ids(p, "A"))
        self.assertTrue(any("upgrade-e2e" in c for c in p.ci))

    def test_config_field_added(self):
        p = plan(["crates/telltale-config/src/schema.rs", "docs/config-schema.json", "docs/examples/telltale.toml", "docs/running/configuration.md"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.test_set, ["telltale", "telltale-api", "telltale-config", "telltale-filter", "telltale-policy", "telltale-support", "telltale-upstream"])
        self.assertNotIn("ui-e2e", ids(p))
        self.assertNotIn("bench-smoke", ids(p), "telltale-config is not on rule 4's list")

    def test_api_route_added(self):
        p = plan([
            "crates/telltale-api/src/routes.rs", "crates/telltale/src/api_backend.rs", "docs/api/openapi.json",
            "docs/api/mcp-tools.json", "ui/src/lib/api-types.ts", "docs/v1-requirements.md",
        ])
        self.assertEqual(p.mode, "narrow")
        for want in ("ui-static", "e2e-agent", "e2e-mcp", "e2e-ctl", "clippy", "test"):
            self.assertIn(want, ids(p))
        self.assertEqual(p.test_set, ["telltale", "telltale-api"])

    def test_metric_added(self):
        p = plan(["crates/telltale/src/metrics.rs", "docs/running/monitoring.md", "deploy/grafana/telltale-dashboard.json"])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(p.test_set, ["telltale"])
        self.assertIn("grafana", ids(p))
        self.assertNotIn("reader:telltale:alerts", ids(p), "the whole telltale crate is tested already, alerts included")
        self.assertNotIn("ui-e2e", ids(p))
        self.assertNotIn("e2e-cluster", ids(p))

    def test_helm_chart(self):
        p = plan(["deploy/helm/telltale/values.yaml", "deploy/helm/telltale/templates/statefulset.yaml"])
        self.assertEqual(p.mode, "narrow")
        for want in ("helm-lint", "helm-render-tests", "helm-alerts", "slo-rules", "reader:telltale:node_update"):
            self.assertIn(want, ids(p))
        self.assertNotIn("clippy", ids(p))

    def test_systemd_installer(self):
        p = plan(["deploy/systemd/install.sh"])
        self.assertIn("e2e-systemd-guided", ids(p))
        self.assertIn("reader:telltale-upstream:presets", ids(p))

    def test_an_end_to_end_script_runs_against_the_binary(self):
        p = plan(["deploy/sinks-e2e.sh"])
        self.assertIn("binary", ids(p))
        self.assertIn("deploy/sinks-e2e.sh", cmds(p)["e2e-changed"])

    def test_embedded_preset_tests_the_crates_that_depend_on_it(self):
        p = plan(["presets/safesearch.toml"])
        self.assertEqual(p.mode, "narrow")
        self.assertIn("telltale-policy", p.test_set)
        self.assertNotIn("telltale-config", p.test_set, "its own tests run by name")
        self.assertEqual(cmds(p)["reader:telltale-config:safesearch"], "cargo test -p telltale-config safesearch")
        self.assertIn("size-proxy", ids(p))
        p = plan(["presets/upstreams.toml"])
        self.assertEqual(p.test_set, ["telltale"])
        self.assertEqual(cmds(p)["reader:telltale-upstream:presets"], "cargo test -p telltale-upstream presets")

    def test_a_preset_data_file_in_another_crates_testdata_is_read_by_the_binary_tests(self):
        p = plan(["crates/telltale-net/testdata/cert.pem"])
        self.assertEqual(p.test_set, ["telltale-net"])
        self.assertTrue({"reader:telltale:server", "reader:telltale:post_quantum_switch", "reader:telltale-upstream:doh3"} <= set(ids(p)))

    def test_bench_files_run_the_harness_and_its_python_tests(self):
        p = plan(["bench/multisource.py"])
        self.assertIn("bench-smoke", ids(p))
        self.assertIn("bench-py-tests", ids(p))

    def test_security_fix_goes_one_level_up(self):
        p = plan(["crates/telltale-support/src/redact.rs"], security=True)
        self.assertEqual(p.mode, "narrow")
        self.assertTrue(p.whole_workspace)
        self.assertEqual(cmds(p)["clippy-ws"], "make clippy")
        self.assertEqual(cmds(p)["test-ws"], "make test")
        self.assertIn("deny", ids(p))
        self.assertTrue(any("mutation proof" in n for n in p.notes))

    def test_agents_workflows_release_tooling_and_the_gates_own_files_escalate(self):
        for f in (
            "AGENTS.md", ".github/workflows/ci.yml", ".github/dependabot.yml", "deploy/release/preflight.sh",
            "Makefile", "tools/gate/map.toml", "tools/gate/gate_for.py", "tools/gate/gate-fast.sh",
        ):
            self.assertEqual(plan([f]).mode, "full", f)
        # spec/01 is not an escalation: nothing but the T0 checks reads it (review of feat/gate-for)
        for f in ("spec/01-requirements.md", "spec/10-roadmap-and-tasks.md", "spec/11-decisions.md", "CONTRIBUTING.md", "site/dev-gates.html", "docs/releasing.md", "tools/other/thing.py"):
            self.assertEqual(plan([f]).mode, "narrow", f)
        p = plan(["spec/01-requirements.md"])
        self.assertTrue({"trace", "site-check", "docs-index"} <= set(ids(p)))

    def test_spectral_config_selects_the_ui_static_checks(self):
        p = plan([".spectral.yaml"])
        self.assertEqual(p.mode, "narrow")
        self.assertIn("ui-static", ids(p))

    def test_an_unmapped_file_escalates_to_the_full_gate(self):
        for f in ("somewhere/new.txt", "crates/telltale-newcrate/src/lib.rs", "newtop.md"):
            p = plan([f])
            self.assertEqual(p.mode, "full", f)
            self.assertEqual(p.unmapped, [f])
            self.assertEqual({e["rule"] for e in p.escalations}, {"unmapped"})
        # even next to files that map fine
        p = plan(["docs/running/blocking.md", "tools/other/thing.py"])
        self.assertEqual(p.mode, "narrow", "tools/** is mapped")
        p = plan(["docs/running/blocking.md", "odd/file"])
        self.assertEqual(p.mode, "full")

    def test_the_full_plan_holds_everything_ci_extra_steps_need(self):
        p = plan(["Cargo.lock"])
        for want in (
            "fmt", "trace", "docs-index", "site-check", "clippy-ws", "test-ws", "dnssec-noprefetch", "election-sim", "fuzz-check",
            "feature-wedge", "feature-dhat", "deny", "ui-static", "ui-e2e", "binary", "helm-lint", "helm-render-tests", "e2e-ctl",
            "e2e-cluster", "e2e-watchdog", "e2e-systemd-guided",
        ):
            self.assertIn(want, ids(p), want)
        order = ids(p)
        self.assertLess(order.index("fmt"), order.index("clippy-ws"))
        self.assertLess(order.index("clippy-ws"), order.index("test-ws"), "a lint is found in a minute, not after the tests")
        self.assertLess(order.index("binary"), order.index("e2e-ctl"))
        for guard in ("guard-clu004", "guard-unsafe", "guard-storage", "guard-crypto"):
            self.assertLess(order.index("clippy-ws"), order.index(guard))
            self.assertLess(order.index(guard), order.index("test-ws"), "the cheap guards before the long test run")
        self.assertEqual(plan(["docs/running/blocking.md"], force_full=True).mode, "full")
        self.assertNotIn("bench-smoke", ids(plan(["Cargo.lock"])), "no hot-path source: the benchmark is not part of the full gate")

    def test_no_changes_is_the_cheap_checks(self):
        p = plan([])
        self.assertEqual(p.mode, "narrow")
        self.assertEqual(ids(p), CFG["policy"]["always"])

    def test_a_required_step_is_never_also_advisory(self):
        for f in (["crates/telltale-cluster/src/x.rs", "ui/src/pages/Alerts.svelte"], ["crates/telltale/src/x.rs"]):
            p = plan(f)
            self.assertFalse(set(ids(p, "R")) & set(ids(p, "A")))


class TestOutput(unittest.TestCase):
    def test_text_names_the_rule_and_the_files_and_says_what_was_not_run(self):
        p = plan(["crates/telltale-cluster/src/election.rs"])
        text = g.render_text(p)
        self.assertIn("PLAN: NARROW", text)
        self.assertIn("crate telltale-cluster changed", text)
        self.assertIn("NOT RUN, AND WHY", text)
        self.assertIn("make gate-full-script", text)
        self.assertIn("cargo test --release -p telltale-cluster --test sim", text)
        full = g.render_text(plan(["Cargo.lock"]))
        self.assertIn("PLAN: FULL GATE", full)
        self.assertIn("manifests", full)

    def test_json_holds_the_plan(self):
        p = plan(["crates/telltale-api/src/routes.rs"])
        d = json.loads(json.dumps(g.to_json(p)))
        self.assertEqual(d["mode"], "narrow")
        self.assertEqual(d["crates"]["changed"], ["telltale-api"])
        self.assertIn("clippy", [s["id"] for s in d["required"]])
        self.assertTrue(all(s["selected_by"] for s in d["required"]))
        self.assertEqual(d["narrow_required_ids"], [s["id"] for s in d["required"]])
        full = g.to_json(plan(["Cargo.lock"]))
        self.assertEqual(full["mode"], "full")
        self.assertEqual(full["escalations"][0]["rule"], "manifests")

    def test_a_full_plan_keeps_the_narrow_ids_for_the_shadow_comparison(self):
        p = plan(["crates/telltale-proto/src/lib.rs"])
        self.assertEqual(p.mode, "full")
        self.assertIn("clippy", p.narrow_ids)
        self.assertNotIn("clippy", [s.id for s in p.ordered("R")], "the full plan lists the whole-workspace steps")

    def test_the_script_is_valid_bash_and_has_one_run_step_per_required_step(self):
        p = plan(["crates/telltale-cluster/src/election.rs"])
        script = g.render_script(p)
        self.assertIn('export RUSTFLAGS="-D warnings"', script)
        self.assertEqual(script.count("\nrun_step ") + script.count("; then run_step "), len([s for s in p.ordered("R") if not CFG["step"].get(s.id, {}).get("manual")]))
        self.assertIn("manual_step size_proxy", script)
        self.assertIn("# advisory, not run: e2e_cluster_rotate".replace("_", "-"), script)
        self.assertIn("GATE_FOR_OVERALL", script)
        if shutil.which("bash"):
            for path in (g.render_script(p), g.render_script(p, with_advisory=True), g.render_script(plan(["Cargo.lock"]))):
                r = subprocess.run(["bash", "-n"], input=path, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_step_whose_program_is_missing_is_skipped_not_dropped(self):
        script = g.render_script(plan(["docs/running/blocking.md"]))
        self.assertIn("command -v cargo", script)
        self.assertIn("skip_step fmt", script)

    def test_script_runs_the_cheap_steps_and_reports(self):
        if not shutil.which("bash"):
            self.skipTest("no bash")
        cfg = {
            "policy": {"rustflags": "-D warnings"},
            "step": {"one": {"tier": "T0", "cmd": "echo hi", "why": "x"}, "two": {"tier": "T0", "cmd": "exit 3", "why": "x"},
                     "three": {"tier": "T0", "cmd": "echo no", "needs": ["no-such-program-xyz"], "why": "x"}},
        }
        p = g.Plan(cfg)
        for sid in ("one", "two", "three"):
            p.add(sid, "R", "test")
        with tempfile.TemporaryDirectory() as tmp:
            source_tree(tmp, git=True)
            r = subprocess.run(["bash", "-c", g.render_script(p)], cwd=tmp, capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("RC_one=0", r.stdout)
        self.assertIn("RC_two=3", r.stdout)
        self.assertIn("SKIPPED_three: needs no-such-program-xyz", r.stdout)
        self.assertIn("GATE_FOR_OVERALL=1", r.stdout)


class TestChangedFiles(unittest.TestCase):
    """The files a branch changed, from a throwaway repository."""

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        return subprocess.run(["git", *args], cwd=self.tmp, capture_output=True, text=True, check=True, env=env).stdout

    def put(self, name, text="x\n"):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(text)

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name
        self.git("init", "-q", "-b", "main")
        self.put("a.txt")
        self.put("keep/b.txt")
        self.put("gone.txt")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "base")
        self.git("checkout", "-q", "-b", "feature")

    def tearDown(self):
        self._dir.cleanup()

    def test_committed_changes_since_the_merge_base_and_the_working_tree(self):
        self.put("c.txt")
        self.put("a.txt", "changed\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "work")
        self.git("rm", "-q", "gone.txt")
        self.git("commit", "-q", "-m", "delete")
        self.put("keep/b.txt", "edited\n")  # uncommitted edit
        self.put("new/dir/untracked.txt")  # untracked
        files, info = g.changed_files("main", self.tmp)
        self.assertEqual(files, ["a.txt", "c.txt", "gone.txt", "keep/b.txt", "new/dir/untracked.txt"])
        self.assertEqual(info["base"], "main")
        committed, _ = g.changed_files("main", self.tmp, committed_only=True)
        self.assertEqual(committed, ["a.txt", "c.txt", "gone.txt"])

    def test_a_base_that_moved_on_is_compared_at_the_merge_base(self):
        self.put("f.txt")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "feature work")
        self.git("checkout", "-q", "main")
        self.put("m.txt")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "main moved")
        self.git("checkout", "-q", "feature")
        files, _ = g.changed_files("main", self.tmp)
        self.assertEqual(files, ["f.txt"], "what main changed is not this branch's change")

    def test_a_rename_is_both_paths(self):
        self.git("mv", "a.txt", "renamed.txt")
        files, _ = g.changed_files("main", self.tmp)
        self.assertEqual(files, ["a.txt", "renamed.txt"])

    def test_an_unknown_base_says_to_fetch(self):
        with self.assertRaises(g.GitError) as cm:
            g.changed_files("origin/main", self.tmp)
        self.assertIn("git fetch", str(cm.exception))


BASH = shutil.which("bash")
GATE_FOR_PY = os.path.join(HERE, "gate_for.py")
GATE_FAST_SH = os.path.join(HERE, "gate-fast.sh")


def run_cli(*args, env=None):
    return subprocess.run([sys.executable, "-I", GATE_FOR_PY, *args], capture_output=True, text=True, cwd=ROOT, env=env)


def main_out(*argv):
    """(rc, stdout, stderr) of gate_for.main in this process."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = g.main(list(argv))
    return rc, out.getvalue(), err.getvalue()


class TestFailSafe(unittest.TestCase):
    """Any doubt is the full plan or a non-zero exit, never a quiet green (review of feat/gate-for, MUST-FIX 1, 2, 5)."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name

    def tearDown(self):
        self._dir.cleanup()

    def link_tools(self, *names):
        for name in names:
            os.symlink(shutil.which(name), os.path.join(self.tmp, name))

    def stub_python(self, c_rc=0, steps=""):
        """A python3 that answers the three calls of gate-fast.sh: the version check (-c), --get and --list-fast."""
        path = os.path.join(self.tmp, "python3")
        with open(path, "w") as f:
            f.write(f"#!/bin/sh\ncase \"$*\" in\n  \"-I -c \"*) exit {c_rc} ;;\n  *--get*) echo '-D warnings' ;;\n  *--list-fast*) printf '{steps}' ;;\nesac\n")
        os.chmod(path, 0o755)

    def gate_fast(self, mode="t0", **env):
        e = {"PATH": self.tmp, "HOME": self.tmp}
        e.update(env)
        return subprocess.run([BASH, GATE_FAST_SH, mode], capture_output=True, text=True, env=e)

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_without_python3_fails_instead_of_running_zero_steps(self):
        self.link_tools("bash")  # not even dirname: the script must not depend on it to find the repository
        r = self.gate_fast()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("python", (r.stdout + r.stderr).lower())
        self.assertNotIn("overall=0", r.stdout)

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_with_python_older_than_3_11_fails(self):
        self.link_tools("bash", "dirname")
        self.stub_python(c_rc=1, steps="one\\t-\\techo hi\\n")
        r = self.gate_fast()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("3.11", r.stdout + r.stderr)

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_with_an_empty_step_list_fails(self):
        self.link_tools("bash", "dirname")
        self.stub_python(steps="")
        r = self.gate_fast()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn("overall=0", r.stdout)

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_a_skipped_required_step_is_not_green_unless_accepted(self):
        self.link_tools("bash", "dirname")
        self.stub_python(steps="one\\t-\\techo hi\\ntwo\\tno-such-program-xyz\\techo no\\n")
        r = self.gate_fast()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP", r.stdout)
        self.assertIn("two", r.stdout)
        accepted = self.gate_fast(GATE_ALLOW_SKIP="1")
        self.assertEqual(accepted.returncode, 0, accepted.stdout + accepted.stderr)
        self.assertIn("skipped: two", accepted.stdout, "an accepted skip is still printed")

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_runs_steps_and_reports_a_failure(self):
        self.link_tools("bash", "dirname")
        self.stub_python(steps="one\\t-\\techo hi\\ntwo\\t-\\texit 3\\nthree\\t-\\techo never\\n")
        r = self.gate_fast()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("FAIL  two", r.stdout)
        self.assertNotIn("never", r.stdout.replace("echo never", ""), "the first failure stops the run")

    @unittest.skipUnless(BASH, "needs bash")
    def test_gate_fast_dry_run_lists_the_real_steps(self):
        r = subprocess.run([BASH, GATE_FAST_SH, "t0"], capture_output=True, text=True, env=dict(os.environ, GATE_DRY_RUN="1"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertGreaterEqual(r.stdout.count("WOULD RUN") + r.stdout.count("SKIP"), 9)

    def test_python_older_than_3_11_is_named(self):
        self.assertIn("3.11", g.python_problem((3, 10, 12)))
        self.assertIsNone(g.python_problem((3, 11, 0)))
        self.assertIsNone(g.python_problem((3, 12, 3)))

    def test_a_bad_base_is_an_error_and_its_script_fails(self):
        r = run_cli("--base", "no-such-ref-xyz")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertRegex(r.stderr, "git fetch|not a git checkout")
        self.assertEqual(r.stdout, "")
        r = run_cli("--base", "no-such-ref-xyz", "--emit-script")
        self.assertEqual(r.returncode, 2)
        self.assertNotEqual(r.stdout.strip(), "", "an empty script is a green `| bash`")
        if BASH:
            self.assertEqual(subprocess.run([BASH, "-n"], input=r.stdout, capture_output=True, text=True).returncode, 0)
            run = subprocess.run([BASH], input=r.stdout, capture_output=True, text=True)
            self.assertEqual(run.returncode, 2, "piped into bash the script must not be green")
            self.assertIn("gate-for", run.stderr)

    def test_a_bad_option_with_emit_script_still_prints_a_failing_script(self):
        r = run_cli("--emit-script", "--no-such-option")
        self.assertNotEqual(r.returncode, 0)
        if BASH:
            self.assertEqual(subprocess.run([BASH], input=r.stdout, capture_output=True, text=True).returncode, 2)

    @needs_checkout
    def test_an_empty_diff_is_not_a_quiet_plan(self):
        r = run_cli("--base", "HEAD", "--committed")
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("no changes", r.stderr)
        self.assertNotIn("PLAN", r.stdout)
        r = run_cli("--base", "HEAD", "--committed", "--emit-script")
        self.assertEqual(r.returncode, 3)
        if BASH:
            self.assertNotEqual(subprocess.run([BASH], input=r.stdout, capture_output=True, text=True).returncode, 0)
        r = run_cli("--base", "HEAD", "--committed", "--json")
        self.assertEqual(r.returncode, 3)
        # asking for it is allowed, and says what it is
        r = run_cli("--base", "HEAD", "--committed", "--allow-empty")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("allow-empty", r.stdout)

    def test_files_are_normalised_before_they_are_matched(self):
        for f in ("docs/../Cargo.lock", "./Cargo.lock", "docs/x/../../Cargo.toml"):
            rc, out, _ = main_out("--files", f)
            self.assertEqual(rc, 0, f)
            self.assertIn("PLAN: FULL GATE", out, f)
        rc, out, _ = main_out("--files", "docs//running/blocking.md")
        self.assertIn("PLAN: NARROW", out)
        self.assertEqual(g.normalise_paths(["docs//running/./blocking.md"]), ["docs/running/blocking.md"])
        for bad in ("../Cargo.lock", "/etc/passwd", "docs/../../x", "", "C:\\x"):
            rc, out, err = main_out("--files", bad)
            self.assertEqual(rc, 2, bad)
            self.assertEqual(out, "")

    @needs_checkout
    def test_a_base_other_than_the_maps_is_an_override(self):
        _, plain, _ = main_out("--base", "HEAD", "--committed", "--allow-empty")
        self.assertIn("--base", plain)

    def test_an_override_is_shown_in_text_json_and_script(self):
        rc, out, _ = main_out("--hot-path", "off", "--files", "crates/telltale-net/src/udp.rs")
        self.assertIn("OVERRIDE", out)
        self.assertIn("hot-path off", out)
        self.assertIn("--files", out)
        rc, out, _ = main_out("--hot-path", "off", "--files", "crates/telltale-net/src/udp.rs", "--json")
        d = json.loads(out)
        self.assertTrue(any("hot-path" in o for o in d["overrides"]))
        rc, out, _ = main_out("--files", "docs/running/blocking.md", "--map", g.MAP)
        self.assertIn("--files", out)
        self.assertNotIn("--map", out, "the default map is no override")
        # a script made with a narrowing override is not green unless the runner accepts it
        rc, out, _ = main_out("--hot-path", "off", "--files", "crates/telltale-net/src/udp.rs", "--emit-script")
        self.assertIn("GATE_FOR_ACCEPT_OVERRIDE", out)
        self.assertIn("OVERRIDES", out)

    @unittest.skipUnless(BASH, "needs bash")
    def test_an_accepted_skip_or_dry_run_ends_with_a_line_that_says_so(self):
        self.link_tools("bash")
        self.stub_python(steps="one\\t-\\techo hi\\ntwo\\tno-such-program-xyz\\techo no\\n")
        accepted = self.gate_fast(GATE_ALLOW_SKIP="1")
        self.assertEqual(accepted.returncode, 0, accepted.stdout)
        last = accepted.stdout.strip().splitlines()[-1]
        self.assertIn("ACCEPTED SKIP", last)
        self.assertIn("two", last)
        dry = self.gate_fast(GATE_DRY_RUN="1")
        self.assertEqual(dry.returncode, 0)
        self.assertIn("DRY RUN", dry.stdout.strip().splitlines()[-1])
        self.assertIn("nothing was checked", dry.stdout)

    @unittest.skipUnless(BASH, "needs bash")
    def test_an_accepted_skip_or_override_in_an_emitted_script_ends_with_a_line_that_says_so(self):
        cfg = {
            "policy": {"rustflags": "-D warnings"},
            "step": {"one": {"tier": "T0", "cmd": "echo hi", "why": "x"},
                     "two": {"tier": "T0", "cmd": "echo no", "needs": ["no-such-program-xyz"], "why": "x"}},
        }
        p = g.Plan(cfg)
        p.add("one", "R", "t")
        p.add("two", "R", "t")
        p.overrides.append("--hot-path off")
        p.narrowing_override = True
        env = {k: v for k, v in os.environ.items() if k not in ("GATE_ALLOW_SKIP", "GATE_FOR_ACCEPT_OVERRIDE")}
        with tempfile.TemporaryDirectory() as tmp:
            source_tree(tmp, git=True)
            r = subprocess.run([BASH, "-c", g.render_script(p)], cwd=tmp, capture_output=True, text=True, env=dict(env, GATE_ALLOW_SKIP="1", GATE_FOR_ACCEPT_OVERRIDE="1"))
            self.assertEqual(r.returncode, 0, r.stdout)
            last = r.stdout.strip().splitlines()[-1]
            self.assertTrue(last.startswith("GATE_FOR_OVERALL=0"), last)
            self.assertIn("ACCEPTED SKIP", last)
            self.assertIn("ACCEPTED NARROWING OVERRIDE", last)
            plain = subprocess.run([BASH, "-c", g.render_script(p)], cwd=tmp, capture_output=True, text=True, env=env)
            self.assertEqual(plain.returncode, 3)
            self.assertNotIn("ACCEPTED", plain.stdout)

    def test_the_text_plan_ends_with_a_line_when_it_was_made_with_overrides(self):
        rc, out, _ = main_out("--files", "crates/telltale-net/src/udp.rs", "--hot-path", "off")
        self.assertIn("PLAN MADE WITH OVERRIDES", out.strip().splitlines()[-1])
        rc, out, _ = main_out("--files", "docs/running/blocking.md")
        self.assertIn("PLAN MADE WITH OVERRIDES", out.strip().splitlines()[-1])

    def test_a_skipped_required_step_makes_the_script_exit_non_zero(self):
        if not BASH:
            self.skipTest("no bash")
        cfg = {
            "policy": {"rustflags": "-D warnings"},
            "step": {"one": {"tier": "T0", "cmd": "echo hi", "why": "x"},
                     "two": {"tier": "T0", "cmd": "echo no", "needs": ["no-such-program-xyz"], "why": "x"}},
        }
        p = g.Plan(cfg)
        for sid in ("one", "two"):
            p.add(sid, "R", "test")
        script = g.render_script(p)
        clean = {k: v for k, v in os.environ.items() if k not in ("GATE_ALLOW_SKIP", "GATE_FOR_ACCEPT_OVERRIDE")}
        with tempfile.TemporaryDirectory() as tmp:
            source_tree(tmp, git=True)
            r = subprocess.run([BASH, "-c", script], cwd=tmp, capture_output=True, text=True, env=clean)
            self.assertNotEqual(r.returncode, 0, r.stdout)
            self.assertIn("GATE_FOR_OVERALL=3", r.stdout)
            self.assertIn("SKIPPED_STEPS: two", r.stdout)
            ok = subprocess.run([BASH, "-c", script], cwd=tmp, capture_output=True, text=True, env=dict(clean, GATE_ALLOW_SKIP="1"))
            self.assertEqual(ok.returncode, 0, ok.stdout)
            self.assertIn("SKIPPED_STEPS: two", ok.stdout)
        # a skipped ADVISORY step does not fail the script
        p = g.Plan(cfg)
        p.add("one", "R", "test")
        p.add("two", "A", "test")
        with tempfile.TemporaryDirectory() as tmp:
            source_tree(tmp, git=True)
            r = subprocess.run([BASH, "-c", g.render_script(p, with_advisory=True)], cwd=tmp, capture_output=True, text=True, env=clean)
            self.assertEqual(r.returncode, 0, r.stdout)

    def test_the_map_tests_do_not_skip_quietly_without_tomllib(self):
        # site/test_gate_map.py under a Python without tomllib: a loud notice, a skip, and a failure where CI says so.
        code = (
            "import sys, unittest\n"
            "sys.modules['tomllib'] = None\n"
            "sys.path.insert(0, 'site')\n"
            "suite = unittest.defaultTestLoader.loadTestsFromName('test_gate_map')\n"
            "res = unittest.TextTestRunner(verbosity=0).run(suite)\n"
            "print('SKIPPED', len(res.skipped), 'FAILED', len(res.failures) + len(res.errors))\n"
            "sys.exit(0 if res.wasSuccessful() else 1)\n"
        )
        base_env = {k: v for k, v in os.environ.items() if k not in ("CI", "GATE_FOR_REQUIRE")}
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, env=base_env)
        self.assertIn("did NOT run", r.stderr + r.stdout)
        self.assertIn("SKIPPED 1", r.stdout)
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, env=dict(base_env, CI="true"))
        self.assertNotEqual(r.returncode, 0, "in CI the check must fail, not skip")
        r = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, text=True, env=dict(base_env, GATE_FOR_REQUIRE="1"))
        self.assertNotEqual(r.returncode, 0)

    def test_the_tracked_file_list_must_be_long_enough_to_prove_anything(self):
        with self.assertRaises(AssertionError):
            sane_tracked([])
        with self.assertRaises(AssertionError):
            sane_tracked(["a"] * (MIN_TRACKED - 1))
        self.assertEqual(len(sane_tracked(["a"] * MIN_TRACKED)), MIN_TRACKED)


# What a full plan runs in place of a narrow step (the whole-workspace step, the whole suite). Written out here on
# purpose: the property below must not borrow the selector's own idea of what is covered.
SUBSUMED_BY = {"clippy": "clippy-ws", "test": "test-ws", "ui-e2e-specs": "ui-e2e", "ui-e2e-i18n": "ui-e2e"}


def narrow_steps_missing_from_full(files):
    """The required steps of the narrow plan for `files` that the full plan for the same files does not hold
    (directly, or through the step that covers them)."""
    narrow = plan(files)
    full = plan(files, force_full=True)
    full_ids = set(ids(full))
    full_cmds = " ".join(cmds(full).values())
    missing = []
    for s in narrow.ordered("R"):
        if s.id in full_ids or SUBSUMED_BY.get(s.id) in full_ids:
            continue
        if s.id.startswith("reader:") and "test-ws" in full_ids:
            continue
        if s.id == "e2e-changed" and all(f in full_cmds for f in s.files):
            continue
        missing.append(s.id)
    return missing


def rule_representatives():
    """One tracked file for each rule (the first that rule matches)."""
    reps = {}
    for p in tracked():
        for r in RULES.match_all(p):
            reps.setdefault(r["id"], p)
    return reps


# One change of each kind.
EVERY_KIND = [
    ["docs/running/blocking.md"], ["docs/running/monitoring.md"], ["spec/11-decisions.md"], ["ui/src/pages/Health.svelte"],
    ["ui/src/locales/fr-FR.json"], ["ui/src/lib/i18n/T.svelte"], ["ui/tests/e2e/12-health-overview.spec.ts"],
    ["crates/telltale-support/src/package.rs"], ["crates/telltale/src/settings.rs"], ["crates/telltale/src/watchdog.rs"],
    ["crates/telltale-recursor/src/proof.rs", "crates/telltale-recursor/tests/wildcard.rs"],
    ["crates/telltale-cluster/src/election.rs"], ["crates/telltale-config/src/schema.rs", "docs/config-schema.json"],
    ["crates/telltale-api/src/routes.rs", "docs/api/openapi.json", "ui/src/lib/api-types.ts"],
    ["crates/telltale/src/metrics.rs", "deploy/grafana/telltale-dashboard.json"],
    ["deploy/helm/telltale/values.yaml"], ["deploy/systemd/install.sh"], ["deploy/sinks-e2e.sh"], ["deploy/ctl-e2e.sh", "deploy/sinks-e2e.sh"],
    ["presets/safesearch.toml"], ["presets/upstreams.toml"], ["crates/telltale-net/testdata/cert.pem"], ["bench/multisource.py"],
    ["crates/telltale-net/src/udp.rs"], ["crates/telltale-upstream/src/validator.rs"], ["crates/telltale-proto/src/lib.rs"],
    ["Cargo.lock"], ["Makefile"], ["weird/x.bin", "docs/x.md"], [".spectral.yaml"], ["fuzz/fuzz_targets/parse_query.rs"],
]


class TestFullIsASupersetOfNarrow(unittest.TestCase):
    """A full plan never holds fewer checks than the narrow plan for the same files (review MUST-FIX 3)."""

    def test_the_review_counterexample(self):
        files = ["bench/test_soak.py", "Cargo.lock"]
        p = plan(files)
        self.assertEqual(p.mode, "full")
        for want in ("bench-py-tests", "bench-smoke"):
            self.assertIn(want, ids(p), want)
        self.assertEqual(narrow_steps_missing_from_full(files), [])

    @needs_checkout
    def test_every_rule_alone_and_in_pairs(self):
        reps = rule_representatives()
        self.assertGreater(len(reps), 30)
        kinds = list(reps.values())
        bad = {}
        for f in kinds:
            m = narrow_steps_missing_from_full([f])
            if m:
                bad[f] = m
        for i, a in enumerate(kinds):
            for b in kinds[i + 1:]:
                m = narrow_steps_missing_from_full([a, b])
                if m:
                    bad[(a, b)] = m
        self.assertEqual(bad, {})

    def test_every_feature_kind_scenario(self):
        for extra in ([], ["Cargo.lock"], ["bench/test_soak.py"], ["ui/src/pages/Alerts.svelte"]):
            for s in EVERY_KIND:
                self.assertEqual(narrow_steps_missing_from_full(s + extra), [], s + extra)

    def test_security_and_many_crate_plans_too(self):
        files = [f"crates/{c}/src/lib.rs" for c in ("telltale-api", "telltale-store", "telltale-support", "telltale-git")] + ["bench/test_multi.py"]
        self.assertEqual(narrow_steps_missing_from_full(files), [])
        full = plan(["crates/telltale-support/src/redact.rs"], security=True, force_full=True)
        self.assertIn("deny", ids(full))


class TestAllMatchingRulesAreUnioned(unittest.TestCase):
    """The first rule no longer wins and hides a stricter one (review SHOULD-FIX 6)."""

    def test_the_i18n_library_needs_the_ui_static_checks_the_end_to_end_suite_and_the_size(self):
        p = plan(["ui/src/lib/i18n/T.svelte"])
        self.assertEqual(p.mode, "narrow")
        for want in ("ui-i18n", "ui-static", "ui-e2e", "size-proxy", "binary"):
            self.assertIn(want, ids(p), want)

    def test_a_locale_file_is_still_only_the_i18n_check(self):
        p = plan(["ui/src/locales/fr-FR.json"])
        self.assertIn("ui-i18n", ids(p))
        self.assertNotIn("ui-e2e", ids(p))
        self.assertEqual(plan(["ui/src/locales/fr-FR.json"]).mode, "narrow")

    def test_a_final_rule_stops_the_search(self):
        p = plan(["ui/tests/e2e/12-health-overview.spec.ts"])
        self.assertIn("ui-e2e-specs", ids(p))
        self.assertNotIn("ui-e2e", ids(p), "the spec rule is final: not the whole suite for one spec")
        p = plan(["ui/tests/e2e/server.ts"])
        self.assertIn("ui-e2e", ids(p))

    def test_match_all_collects_every_rule_up_to_a_final_one(self):
        self.assertEqual([r["id"] for r in RULES.match_all("ui/src/lib/i18n/T.svelte")], ["ui-i18n-code", "ui-source"])
        self.assertEqual([r["id"] for r in RULES.match_all("ui/tests/e2e/12-health-overview.spec.ts")], ["ui-specs"])
        self.assertEqual(RULES.match_all("weird/x.bin"), [])
        self.assertEqual(RULES.classify("ui/src/lib/i18n/T.svelte")["id"], "ui-i18n-code", "classify is the first rule")

    @needs_checkout
    def test_a_plan_holds_the_steps_of_every_rule_that_matches_each_file(self):
        # For every tracked file the plan requires the union of its matching rules' required steps.
        checked = 0
        for f in tracked():
            matching = RULES.match_all(f)
            if len(matching) < 2:
                continue
            p = plan([f])
            held = {s.id for s in p.sel.values() if s.level == "R"} | set(p.narrow_ids)
            for r in matching:
                for sid in r.get("r", []):
                    covered = sid in held or any(sid == sub and cover in held for sub, cover in SUBSUMED_BY.items())
                    self.assertTrue(covered or p.mode == "full", f"{f}: rule {r['id']} requires {sid}")
            checked += 1
        self.assertGreater(checked, 50)

    @needs_checkout
    def test_the_overlaps_between_rules_are_the_expected_ones(self):
        # A new overlap must be looked at: does the later rule add what it should, or does it need `final`?
        seen = {}
        for f in tracked():
            m = tuple(r["id"] for r in RULES.match_all(f))
            if len(m) > 1:
                seen[m] = seen.get(m, 0) + 1
        self.assertEqual(sorted(seen), sorted(EXPECTED_OVERLAPS))


EXPECTED_OVERLAPS = [
    ("manifests", "crates"),
    ("docs-generated", "docs-text"),
    ("openapi", "docs-generated", "docs-text"),
    ("ui-i18n-code", "ui-source"),
    ("crates", "telltale-cluster-files"),
    ("crates", "telltale-sinks-files"),
    ("crates", "telltale-routers-files"),
    ("crates", "telltale-doh-files"),
    ("crates", "telltale-ctl-files"),
    ("crates", "telltale-backup-files"),
    ("crates", "telltale-watchdog-files"),
    ("crates", "telltale-git-files"),
    ("crates", "telltale-mcp-files"),
]


class TestFuzzFeaturesAndEndToEnd(unittest.TestCase):
    """Steps no CI job runs are selected by the changes that can break them (review SHOULD-FIX 8)."""

    def test_the_fuzz_crate_depends_on_what_its_manifest_says(self):
        self.assertEqual(
            GRAPH.fuzz_deps,
            {"telltale-proto", "telltale-cache", "telltale-config", "telltale-filter", "telltale-store", "telltale-telemetry",
             "telltale-support", "telltale-net", "telltale-cluster", "telltale-upstream"},
        )
        self.assertLessEqual(GRAPH.fuzz_deps, GRAPH.names)

    def test_a_source_change_in_a_crate_the_fuzz_crate_builds_requires_the_fuzz_check(self):
        for c in ("telltale-config", "telltale-store", "telltale-telemetry", "telltale-support", "telltale-cluster", "telltale-cache", "telltale-filter"):
            p = plan([f"crates/{c}/src/lib.rs"])
            if p.mode == "narrow":
                self.assertIn("fuzz-check", ids(p), c)
            else:  # an escalation: the full plan holds it
                self.assertIn("fuzz-check", ids(p), c)
        # a crate the fuzz crate does not build does not
        self.assertNotIn("fuzz-check", ids(plan(["crates/telltale-api/src/routes.rs"])))
        self.assertNotIn("fuzz-check", ids(plan(["crates/telltale-config/tests/config.rs"])), "a test file is not in the fuzz build")

    def test_the_binary_crates_source_requires_the_feature_builds_and_an_end_to_end_step(self):
        p = plan(["crates/telltale/src/settings.rs"])
        self.assertEqual(p.mode, "narrow")
        for want in ("feature-wedge", "feature-dhat", "binary", "e2e-ctl"):
            self.assertIn(want, ids(p), want)
        p = plan(["crates/telltale/tests/datadir_lock.rs"])
        self.assertNotIn("feature-dhat", ids(p), "a test file does not change the feature builds")

    def test_the_binary_crates_files_select_the_end_to_end_scripts_of_their_area(self):
        for path, want in (
            ("crates/telltale/src/watchdog.rs", "e2e-watchdog"),
            ("crates/telltale/src/replication.rs", "e2e-cluster"),
            ("crates/telltale/src/node_removal.rs", "e2e-cluster-remove"),
            ("crates/telltale/src/sinks.rs", "e2e-sinks"),
            ("crates/telltale/src/server_doh_tests.rs", "e2e-doh"),
            ("crates/telltale/src/backup.rs", "e2e-backup"),
            ("crates/telltale/src/routers.rs", "e2e-routers"),
            ("crates/telltale/src/gitsource.rs", "e2e-cluster-git"),
            ("crates/telltale/src/ctl.rs", "e2e-ctl"),
            ("crates/telltale/src/mcp_stdio.rs", "e2e-mcp"),
        ):
            p = plan([path])
            self.assertIn(want, ids(p) + ids(p, "A"), path)

    def test_an_end_to_end_script_that_needs_docker_or_the_internet_is_not_run_by_e2e_changed(self):
        ci_only = [p for p in CFG["ci_only"] if re.match(r"^deploy/[a-z-]+-e2e\.sh$", p)]
        self.assertTrue(ci_only)
        for script in ci_only:
            p = plan([script])
            self.assertNotIn("e2e-changed", ids(p), script)
            self.assertTrue(any(script in c for c in p.ci), f"{script} is left to CI, and the plan says so")
        # a runnable script still runs, with its CI-only neighbour left out
        p = plan(["deploy/sinks-e2e.sh", "deploy/ecs-e2e.sh"])
        self.assertIn("deploy/sinks-e2e.sh", cmds(p)["e2e-changed"])
        self.assertNotIn("ecs-e2e", cmds(p)["e2e-changed"])
        self.assertIn("-f", cmds(p)["e2e-changed"], "a script that was deleted in the diff is not run")


def _ci_run_commands(text=None):
    """The cargo, npm, npx, make, helm and ct commands of ci.yml's run steps, normalised: no env prefix, no `| tee`."""
    lines = (text if text is not None else read(".github", "workflows", "ci.yml")).splitlines()
    cmds_, i = [], 0
    while i < len(lines):
        m = re.match(r"^(\s*)(- )?run:\s*(.*)$", lines[i])
        if not m:
            i += 1
            continue
        key_indent = len(m.group(1)) + (2 if m.group(2) else 0)
        rest = m.group(3).strip()
        block = []
        if rest and rest not in ("|", ">", "|-"):
            block.append(rest)
            i += 1
        else:
            i += 1
            while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > key_indent):
                block.append(lines[i].strip())
                i += 1
        text = "\n".join(block).replace("\\\n", " ")
        for line in text.splitlines():
            line = re.sub(r"^(?:[A-Za-z_][A-Za-z0-9_]*=(?:\"[^\"]*\"|\S+)\s+)+", "", line.strip())
            line = re.sub(r"\s*2>&1\s*\|\s*tee\b.*$", "", line)
            line = re.sub(r"\s+", " ", line).strip()
            if re.match(r"^(cargo|npm|npx|make|helm|ct)\b", line):
                cmds_.append(line)
    return cmds_


def _expand_make(cmd):
    """`make fmt` and the like, plus the recipe of that Makefile target."""
    mk = read("Makefile")
    out = [cmd]
    for target in re.findall(r"\bmake ([a-z][a-z-]*)", cmd):
        m = re.search(rf"^{re.escape(target)}:[^\n]*\n((?:\t[^\n]*\n)+)", mk, re.M)
        if m:
            out += [re.sub(r"\s+", " ", x.strip()) for x in m.group(1).splitlines()]
    return out


class TestCiAndTheFullGateAgree(unittest.TestCase):
    """A cargo, npm or make step added to ci.yml is in the full gate or named in the map (review, vacuity (d))."""

    def test_every_ci_command_is_in_a_step_or_listed_with_a_reason(self):
        found = _ci_run_commands()
        self.assertGreater(len(found), 20, found)
        haystack = "\n".join(re.sub(r"\s+", " ", x) for d in CFG["step"].values() for x in _expand_make(d["cmd"]))
        listed = CFG.get("ci_commands", {})
        missing = [c for c in found if c not in haystack and c not in listed]
        self.assertEqual(missing, [], "ci.yml runs commands that no step of tools/gate/map.toml has: add a step, or a [ci_commands] entry with the reason")
        stale = [c for c in listed if c not in found]
        self.assertEqual(stale, [], "[ci_commands] names commands ci.yml no longer runs")
        for c, why in listed.items():
            self.assertTrue(why.strip(), c)

    def test_every_ci_job_is_in_the_job_table_and_its_steps_exist(self):
        text = read(".github", "workflows", "ci.yml")
        jobs = set(re.findall(r"^  ([a-z][a-z0-9-]*):\s*$", text[text.index("\njobs:"):], re.M))
        self.assertTrue({"fmt", "clippy", "test", "deny", "site", "ui", "helm", "native", "migration"} <= jobs, jobs)
        self.assertEqual(sorted(jobs), sorted(CFG["ci_job"]), "[ci_job] names each job of ci.yml (the replay reads it)")
        for job, steps in CFG["ci_job"].items():
            for sid in steps:
                if sid != "ci-only":  # the job also runs scripts no step has
                    self.assertIn(sid, CFG["step"], f"{job}: {sid}")
        ci = read(".github", "workflows", "ci.yml")
        for job in ("helm", "native", "migration"):  # each runs at least one [ci_only] script
            body = re.split(r"(?m)^  (?=[a-z][a-z0-9-]*:\s*$)", ci[ci.index("\njobs:"):])
            body = next(b for b in body if b.startswith(job + ":"))
            self.assertTrue([s for s in CFG["ci_only"] if s in body], job)
            self.assertIn("ci-only", CFG["ci_job"][job], job)

    def test_the_command_reader_notices_a_new_step(self):
        # the reader finds a command a workflow gains (a mutation of ci.yml's text)
        text = "jobs:\n  x:\n    steps:\n      - run: cargo doc --no-deps\n      - name: y\n        run: |\n          set -e\n          npm run lint \\\n            --fix\n"
        self.assertEqual(_ci_run_commands(text), ["cargo doc --no-deps", "npm run lint --fix"])


def _readme_section(title):
    text = read("bench", "README.md")
    start = text.index(title)
    m = re.search(r"^#{2,3} ", text[start + len(title):], re.M)
    return text[start: start + len(title) + (m.start() if m else len(text))]


class TestTheWordsAgreeWithTheMap(unittest.TestCase):
    def test_the_readmes_full_gate_names_every_full_step(self):
        section = _readme_section("### The full gate")
        missing = [sid for sid, d in CFG["step"].items() if d.get("full") and f"`{sid}`" not in section]
        self.assertEqual(missing, [], "bench/README.md 'The full gate' lists the map's full set: name these steps")

    def test_rule_10_says_a_round_runs_its_narrow_gate_and_not_the_full_one(self):
        rule = [ln for ln in read("AGENTS.md").splitlines() if ln.startswith("10. ")][0]
        for want in (
            "in a round of work (one branch), the required steps `make gate-for` lists for your diff",
            "not the full gate unless `gate-for` prints it",
            "a security fix goes one level above its area",
            "on the integration tree before anything is pushed to `main` (a single branch included), and always before a release, the full gate",
            "CI stays the full set on every push and is never narrowed",
            "ADR-315",
        ):
            self.assertIn(want, rule)

    def test_the_readme_says_what_a_round_runs_and_what_is_risked(self):
        section = _readme_section("## Before you push: the checks")
        head = section[: section.index("\n1. ")]
        self.assertIn("A round of work (one branch) does not run the full gate", head)
        self.assertIn("ADR-315", head)
        self.assertIn("second full gate", section)
        self.assertNotIn("never a release", read("bench", "README.md"))

    def test_no_text_still_says_a_round_also_runs_the_full_gate(self):
        stale = re.compile(
            r"full gate as well|as well as the (full|narrow) |in addition to the full gate|until ADR-314's shadow run holds"
            r"|narrow tiers (are|stay) advi|advisory until|a round (of work )?(also )?runs the full gate"
            r"|before a batch is pushed|before the owner pushes a batch",
            re.I,
        )
        for parts in (
            ("AGENTS.md",), ("CONTRIBUTING.md",), ("Makefile",), ("bench", "README.md"), ("site", "dev-gates.html"),
            ("tools", "gate", "gate_for.py"), ("tools", "gate", "gate-fast.sh"), ("tools", "gate", "map.toml"),
            ("spec", "10-roadmap-and-tasks.md"),
        ):
            flat = " ".join(re.sub(r"<[^>]+>", "", read(*parts)).replace("**", "").split())
            found = stale.search(flat)
            self.assertIsNone(found, f"{'/'.join(parts)}: {found and flat[max(0, found.start() - 80): found.end() + 80]}")

    def test_adr_314_points_at_its_amendment(self):
        adr = read("spec", "11-decisions.md")
        old = adr[adr.index("## ADR-314"): adr.index("## ADR-315")]
        self.assertIn("Amended by ADR-315", old)
        new = adr[adr.index("## ADR-315"):]
        heading = new.splitlines()[0]
        self.assertIn("amends ADR-314", heading)
        self.assertTrue(heading.endswith("(Accepted)"), heading)
        for want in ("second full gate", "integration", "after the push", "owner's signature", "no longer a precondition", "security fix"):
            self.assertIn(want, new, want)

    def test_the_hot_cli_names_for_the_rule_text_exist(self):
        # the commands the rule text tells a reader to run are the ones the Makefile has
        mk = read("Makefile")
        for target in ("gate-for", "gate-t0", "gate-fast", "gate-full-script"):
            self.assertIn(f"\n{target}:", mk)


class TestTheAdrDefinesTheShadowRun(unittest.TestCase):
    def test_the_adr_defines_the_shadow_run_strictly(self):
        adr = read("spec", "11-decisions.md")
        adr = adr[adr.index("## ADR-314"):]
        for want in ("plan_mode", "narrow", "retrospective", "signed by the owner", "26%", "floor, not proof", "after the push"):
            self.assertIn(want, adr, want)


class TestShadowRunReplay(unittest.TestCase):
    """`gate_for.py --replay`: the retrospective half of the shadow run (ADR-314), from records the coordinator pastes."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name
        self.git("init", "-q", "-b", "main")
        self.shas = {}
        for label, path in (("support", "crates/telltale-support/src/x.rs"), ("docs", "docs/x.md"), ("lock", "Cargo.lock")):
            full = os.path.join(self.tmp, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write(label + "\n")
            self.git("add", "-A")
            self.git("commit", "-q", "-m", label)
            self.shas[label] = self.git("rev-parse", "HEAD").strip()

    def tearDown(self):
        self._dir.cleanup()

    def git(self, *args):
        env = dict(os.environ, GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
        return subprocess.run(["git", *args], cwd=self.tmp, capture_output=True, text=True, check=True, env=env).stdout

    def replay(self, records):
        return g.replay(records, self.tmp, CFG, GRAPH, RULES)

    def test_a_failure_inside_the_narrow_plan_is_covered_and_one_outside_is_a_miss(self):
        r = self.replay([
            {"sha": self.shas["support"], "failed": ["clippy:telltale-support"]},
            {"sha": self.shas["support"], "failed": ["test:telltale"]},
            {"sha": self.shas["support"], "failed": ["clippy:telltale-recursor"]},
            {"sha": self.shas["support"], "failed": ["step:ui-e2e"]},
            {"sha": self.shas["docs"], "failed": ["step:site-check"]},
            {"sha": self.shas["docs"], "failed": ["job:site"]},
            {"sha": self.shas["docs"], "failed": ["job:oidc"]},
        ])
        verdicts = [row["verdict"] for row in r["rows"]]
        self.assertEqual(verdicts, ["covered", "covered", "miss", "miss", "covered", "covered", "miss"])
        self.assertEqual((r["narrow"], r["misses"], r["covered"]), (7, 3, 4))

    def test_a_job_token_is_covered_only_when_every_step_of_the_job_is_in_the_plan(self):
        r = self.replay([
            {"sha": self.shas["support"], "failed": ["job:test"]},      # test-ws is not in a crate-level plan
            {"sha": self.shas["support"], "failed": ["job:clippy"]},    # clippy-ws neither
            {"sha": self.shas["support"], "failed": ["job:ui"]},
            {"sha": self.shas["support"], "failed": ["job:test (ubuntu-24.04-arm)"]},
            {"sha": self.shas["support"], "failed": ["job:fmt"]},       # one step, in every plan
            {"sha": self.shas["docs"], "failed": ["job:site"]},         # every step of the job is tier 0
        ])
        self.assertEqual([row["verdict"] for row in r["rows"]], ["miss", "miss", "miss", "miss", "covered", "covered"])
        self.assertIn("test-ws", r["rows"][0]["detail"])
        # a whole-workspace plan (a security fix) does hold the whole-workspace steps
        plan_ws = plan(["crates/telltale-support/src/x.rs"], security=True)
        self.assertEqual(g._failure_covered(plan_ws, "job:clippy", CFG)[0], True)
        self.assertEqual(g._failure_covered(plan_ws, "job:oidc", CFG)[0], False)

    def test_a_job_that_runs_scripts_no_step_has_is_never_covered(self):
        # REQ: DOC-006 — every step of the job held is still not the job: helm also runs deploy/helm/e2e.sh
        everything = plan([], files_unknown=True)
        everything.narrow_ids = [s.id for s in everything.ordered("R")]
        for job in ("helm", "native", "migration"):
            held = [s for s in CFG["ci_job"][job] if s != "ci-only"]
            self.assertLessEqual(set(held), set(everything.narrow_ids), job)
            ok, detail = g._failure_covered(everything, "job:" + job, CFG)
            self.assertIs(ok, False, job)
            self.assertIn("no step", detail)
        self.assertIs(g._failure_covered(everything, "job:deny", CFG)[0], True, "a job whose steps are all of it is covered")

    def test_a_record_with_a_base_is_planned_for_the_whole_range(self):
        before = self.git("rev-parse", "HEAD").strip()
        for path in ("crates/telltale-support/src/y.rs", "docs/y.md"):
            full = os.path.join(self.tmp, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "w") as f:
                f.write("y\n")
            self.git("add", "-A")
            self.git("commit", "-q", "-m", path)
        head = self.git("rev-parse", "HEAD").strip()
        failed = ["clippy:telltale-support"]
        r = self.replay([
            {"sha": head, "failed": failed},                         # the last commit alone: a docs file
            {"sha": head, "base": before, "failed": failed},         # the push: the crate is in it
            {"sha": head, "base": "0" * 40, "failed": failed},       # a base nobody has is an error, not a pass
            {"sha": head, "base": head, "failed": failed},           # an empty range claims nothing
            {"base": before, "failed": failed},                      # no commit named: not "up to HEAD"
        ])
        self.assertEqual([row["verdict"] for row in r["rows"]], ["miss", "covered", "error", "error", "error"])

    def test_the_replay_output_says_job_tokens_are_strict(self):
        text = g.render_replay(self.replay([{"sha": self.shas["docs"], "failed": ["job:site"]}]))
        self.assertIn("STRICT", text)

    def test_a_record_whose_plan_is_the_full_gate_is_not_a_narrow_claim(self):
        r = self.replay([{"sha": self.shas["lock"], "failed": ["step:ui-e2e"]}])
        self.assertEqual(r["rows"][0]["verdict"], "full-mode")
        self.assertEqual((r["narrow"], r["misses"], r["full_mode"]), (0, 0, 1))

    def test_flake_and_infra_labels_count_only_with_the_owners_signature(self):
        r = self.replay([
            {"sha": self.shas["support"], "failed": ["step:ui-e2e"], "kind": "flake"},
            {"sha": self.shas["support"], "failed": ["step:ui-e2e"], "kind": "flake", "signed_by": "owner"},
            {"sha": self.shas["support"], "failed": ["step:ui-e2e"], "kind": "infra", "signed_by": "someone else"},
        ])
        self.assertEqual([row["verdict"] for row in r["rows"]], ["miss", "excluded", "miss"])
        self.assertEqual(r["misses"], 2)

    def test_an_unknown_commit_is_an_error_not_a_pass(self):
        r = self.replay([{"sha": "0" * 40, "failed": ["step:fmt"]}])
        self.assertEqual(r["rows"][0]["verdict"], "error")
        self.assertEqual(r["errors"], 1)

    def test_the_summary_bounds_the_miss_rate_and_says_it_is_a_floor(self):
        self.assertAlmostEqual(g.miss_rate_bound(10), 0.259, places=3)
        self.assertAlmostEqual(g.miss_rate_bound(100), 0.0295, places=3)
        text = g.render_replay(self.replay([{"sha": self.shas["docs"], "failed": ["step:site-check"]}]))
        self.assertIn("floor, not proof", text)
        self.assertIn("95%", text)

    def test_the_command_line_reads_json_lines_and_exits_non_zero_on_a_miss(self):
        path = os.path.join(self.tmp, "records.jsonl")
        with open(path, "w") as f:
            f.write(json.dumps({"sha": self.shas["docs"], "failed": ["step:site-check"]}) + "\n")
            f.write("\n# a comment line\n")
            f.write(json.dumps({"sha": self.shas["docs"], "failed": ["step:ui-e2e"]}) + "\n")
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = g.main(["--replay", path, "--replay-root", self.tmp])
        self.assertEqual(rc, 1, out.getvalue() + err.getvalue())
        self.assertIn("miss", out.getvalue())
        with open(path, "w") as f:
            f.write(json.dumps({"sha": self.shas["docs"], "failed": ["step:site-check"]}) + "\n")
        with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(g.main(["--replay", path, "--replay-root", self.tmp]), 0)


def copied_tree(tmp):
    """The parts of the repository gate_for.py reads to plan, copied without .git: a build machine's view."""
    wanted = ["tools/gate/gate_for.py", "tools/gate/gate-fast.sh", "tools/gate/map.toml", "tools/gate/unchanged.sh", "fuzz/Cargo.toml", "Makefile"]
    wanted += [f"crates/{c}/Cargo.toml" for c in sorted(GRAPH.names)]
    for rel in wanted:
        to = os.path.join(tmp, rel)
        os.makedirs(os.path.dirname(to), exist_ok=True)
        shutil.copyfile(os.path.join(ROOT, rel), to)


def clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in ("GATE_ALLOW_SKIP", "GATE_ALLOW_NO_GIT", "GATE_FOR_ACCEPT_OVERRIDE") and not k.startswith("GIT_")}
    env.update(extra)
    return env


@unittest.skipUnless(BASH, "needs bash")
class TestASourceTreeWithoutGit(unittest.TestCase):
    """REQ: DOC-006 (ADR-315) — what a build machine is sent has no .git."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name
        copied_tree(self.tmp)

    def tearDown(self):
        self._dir.cleanup()

    def cli(self, *args, tree=None):
        script = os.path.join(tree or self.tmp, "tools", "gate", "gate_for.py")
        return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True, cwd=tree or self.tmp, env=clean_env())

    def bash(self, script, cwd=None, **env):
        return subprocess.run([BASH], input=script, capture_output=True, text=True, cwd=cwd or self.tmp, env=clean_env(**env))

    def test_files_plans_as_in_a_checkout(self):
        for files, head in ((["docs/running/blocking.md"], "PLAN: NARROW"), (["Cargo.lock"], "PLAN: FULL GATE"), (["odd/file"], "PLAN: FULL GATE")):
            r = self.cli("--files", *files)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn(head, r.stdout, files)
        r = self.cli("--files", "crates/telltale-support/src/package.rs", "--json")
        self.assertEqual(r.returncode, 0, r.stderr)
        d = json.loads(r.stdout)
        self.assertEqual(d["narrow_required_ids"], ids(plan(["crates/telltale-support/src/package.rs"])))
        self.assertIs(d["files_unknown"], False)
        r = self.cli("--files", "docs/running/blocking.md", "--emit-script")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("run_step docs_index", r.stdout)

    def test_the_changed_files_cannot_be_asked_for(self):
        for args in ([], ["--base", "HEAD", "--allow-empty"], ["--committed"], ["--allow-empty"], ["--json"]):
            r = self.cli(*args)
            self.assertEqual(r.returncode, 2, (args, r.stdout))
            self.assertIn("not a git checkout", r.stderr, args)
            self.assertEqual(r.stdout, "")
        r = self.cli("--emit-script")
        self.assertEqual(r.returncode, 2)
        self.assertEqual(self.bash(r.stdout).returncode, 2, "piped into bash the script must not be green")
        for args in (["--full", "--base", "HEAD"], ["--full", "--committed"]):
            r = self.cli(*args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("no .git", r.stderr)

    def test_a_repository_above_the_tree_does_not_answer_for_it(self):
        with tempfile.TemporaryDirectory() as outer:
            env = clean_env(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
            for args in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"]):
                subprocess.run(["git", *args], cwd=outer, check=True, env=env, capture_output=True)
            inner = os.path.join(outer, "copy")
            os.makedirs(inner)
            copied_tree(inner)
            r = self.cli("--base", "HEAD", tree=inner)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertIn("not a git checkout", r.stderr)
            with self.assertRaises(g.GitError):
                g.changed_files("HEAD", inner)

    def test_the_full_gate_script_is_made_and_holds_every_step(self):
        r = self.cli("--full", "--emit-script")
        self.assertEqual(r.returncode, 0, r.stderr)
        script = r.stdout
        self.assertEqual(subprocess.run([BASH, "-n"], input=script, capture_output=True, text=True).returncode, 0)
        full = plan([], files_unknown=True)
        for sid in ids(full):
            name = re.sub(r"[^A-Za-z0-9_]", "_", sid)
            self.assertRegex(script, rf"(run_step|manual_step) {name}\b", sid)
        for want in ("bench_smoke", "bench_py_tests", "test_ws", "ui_e2e", "trace"):
            self.assertIn(f"run_step {want} ", script)
        self.assertIn("manual_step size_proxy", script)
        self.assertNotIn("--show-toplevel", script)
        self.assertIn("skip_nogit tracked_files", script)
        self.assertIn("skip_nogit i18n_previous", script)
        self.assertIn("the changed files are unknown", script)
        self.assertIn("GATE_ALLOW_NO_GIT", script)
        text = self.cli("--full")
        self.assertIn("PLAN: FULL GATE (asked for", text.stdout)
        self.assertIn("no narrow plan for the shadow log", text.stdout)
        d = json.loads(self.cli("--full", "--json").stdout)
        self.assertEqual((d["files_unknown"], d["narrow_required_ids"], d["mode"]), (True, [], "full"))

    def test_with_the_files_unknown_no_narrow_step_is_left_out(self):
        unknown = plan([], files_unknown=True)
        held, text = set(ids(unknown)), " ".join(cmds(unknown).values())
        for files in EVERY_KIND:
            for s in plan(files).ordered("R"):
                covered = s.id in held or SUBSUMED_BY.get(s.id) in held
                covered = covered or (s.id.startswith("reader:") and "test-ws" in held)
                covered = covered or (s.id == "e2e-changed" and all(f in text for f in s.files))
                self.assertTrue(covered, f"{files}: {s.id}")
        for sid, d in CFG["step"].items():  # and every step a rule or a crate can require, not only these examples
            can = any(sid in r.get("r", []) for r in CFG["rule"]) or any(sid in c.get("r", []) + c.get("src_r", []) for c in CFG["crate"].values())
            if can and "{files}" not in d["cmd"] and "{ui_files}" not in d["cmd"]:
                self.assertTrue(sid in held or SUBSUMED_BY.get(sid) in held, sid)

    def small_script(self, *step_ids, make_in_checkout=False):
        cfg = {"policy": {"rustflags": "-D warnings"}, "step": {sid: {"tier": "T0", "cmd": f"echo ran-{sid}", "why": "x"} for sid in step_ids}}
        p = g.Plan(cfg)
        for sid in step_ids:
            p.add(sid, "R", "t")
        return g.render_script(p)

    def test_checks_that_need_git_are_skipped_loudly_and_not_green_unless_accepted(self):
        script = self.small_script("gate-map", "site-selftest", "ui-static")
        r = self.bash(script)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("SKIPPED_tracked_files:", r.stdout)
        self.assertIn("SKIPPED_i18n_previous:", r.stdout)
        self.assertIn("SKIPPED_NO_GIT: tracked_files i18n_previous", r.stdout)
        self.assertIn("ran-gate-map", r.stdout, "the step itself still runs")
        self.assertIn("GATE_FOR_OVERALL=3", r.stdout)
        self.assertEqual(self.bash(script, GATE_ALLOW_SKIP="1").returncode, 3, "accepting missing programs does not accept this")
        ok = self.bash(script, GATE_ALLOW_NO_GIT="1")
        self.assertEqual(ok.returncode, 0, ok.stdout)
        self.assertIn("ACCEPTED NO GIT: tracked_files i18n_previous", ok.stdout.strip().splitlines()[-1])
        # a checkout with one commit (a depth-1 clone) has nothing to compare the locale files with
        commit_history(self.tmp, commits=1)
        r = self.bash(script)
        self.assertEqual(r.returncode, 3, r.stdout)
        self.assertIn("SKIPPED_NO_GIT: i18n_previous", r.stdout)
        # with a previous commit the same script says nothing of it
        commit_history(self.tmp)
        r = self.bash(script)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("SKIPPED_tracked_files", r.stdout)
        self.assertIn("SKIPPED_NO_GIT: none", r.stdout)
        # a script without those steps has nothing to skip
        self.assertNotIn("skip_nogit tracked_files", self.small_script("fmt"))

    def test_a_script_finds_the_top_of_the_tree_and_fails_outside_one(self):
        script = self.small_script("fmt")
        sub = os.path.join(self.tmp, "crates", "telltale")
        cfg_script = script.replace("run_step fmt bash -c 'echo ran-fmt'", "run_step fmt bash -c 'test -f tools/gate/map.toml'")
        self.assertNotEqual(cfg_script, script)
        self.assertEqual(self.bash(cfg_script, cwd=sub).returncode, 0)
        with tempfile.TemporaryDirectory() as elsewhere:
            r = self.bash(script, cwd=elsewhere)
            self.assertEqual(r.returncode, 2, r.stdout)
            self.assertNotIn("ran-fmt", r.stdout)
            self.assertIn("source tree", r.stderr)

    def test_gate_fast_does_not_call_a_partial_check_green(self):
        stub = os.path.join(self.tmp, "stub")
        os.makedirs(stub)
        with open(os.path.join(stub, "python3"), "w") as f:
            f.write("#!/bin/sh\ncase \"$*\" in\n  \"-I -c \"*) exit 0 ;;\n  *--get*) echo '-D warnings' ;;\n  *--list-fast*) printf 'gate-map\\t-\\techo map\\nsite-selftest\\t-\\techo self\\n' ;;\nesac\n")
        os.chmod(os.path.join(stub, "python3"), 0o755)
        script = os.path.join(self.tmp, "tools", "gate", "gate-fast.sh")
        path = stub + os.pathsep + os.environ["PATH"]

        def run(**env):
            return subprocess.run([BASH, script, "t0"], capture_output=True, text=True, env=clean_env(PATH=path, **env))

        r = run()
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertEqual(r.stdout.count("SKIP  tracked_files"), 1)
        self.assertEqual(run(GATE_ALLOW_SKIP="1").returncode, 3)
        ok = run(GATE_ALLOW_NO_GIT="1")
        self.assertEqual(ok.returncode, 0, ok.stdout)
        self.assertIn("ACCEPTED NO GIT: tracked_files", ok.stdout.strip().splitlines()[-1])
        os.makedirs(os.path.join(self.tmp, ".git"))
        r = run()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertNotIn("tracked_files", r.stdout)
        os.rmdir(os.path.join(self.tmp, ".git"))
        # the i18n step: only a checkout with a previous commit compares
        with open(os.path.join(stub, "python3"), "w") as f:
            f.write("#!/bin/sh\ncase \"$*\" in\n  \"-I -c \"*) exit 0 ;;\n  *--get*) echo '-D warnings' ;;\n  *--list-fast*) printf 'ui-i18n\\t-\\techo i18n\\n' ;;\nesac\n")
        for commits, rc in ((1, 3), (2, 0)):
            commit_history(self.tmp, commits=commits)
            r = run()
            self.assertEqual(r.returncode, rc, (commits, r.stdout))
            self.assertEqual("SKIP  i18n_previous" in r.stdout, rc == 3, r.stdout)


@unittest.skipUnless(BASH and shutil.which("cmp") and shutil.which("diff"), "needs bash, cmp and diff")
class TestGeneratedFilesAreUnchanged(unittest.TestCase):
    """REQ: DOC-006 (ADR-315) — tools/gate/unchanged.sh, what ui-static uses in place of `git diff`."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = self._dir.name
        self.path = os.path.join(self.tmp, "api types.ts")
        self.put("committed\n")

    def tearDown(self):
        self._dir.cleanup()

    def put(self, text):
        with open(self.path, "w") as f:
            f.write(text)

    def get(self):
        with open(self.path) as f:
            return f.read()

    def run_it(self, command, *files):
        script = os.path.join(HERE, "unchanged.sh")
        return subprocess.run([BASH, script, *(files or ["api types.ts"]), "--", "bash", "-c", command], capture_output=True, text=True, cwd=self.tmp)

    def test_a_generator_that_writes_the_same_file_passes(self):
        r = self.run_it("printf 'committed\\n' > 'api types.ts'")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_a_stale_file_fails_every_time(self):
        for _ in range(2):  # the file is put back, so the second run is not green on what the first one wrote
            r = self.run_it("echo regenerated > 'api types.ts'")
            self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
            self.assertIn("regenerate", r.stderr)
            self.assertEqual(self.get(), "committed\n")

    def test_a_removed_or_missing_file_and_a_failed_generator_fail(self):
        self.assertEqual(self.run_it("rm 'api types.ts'").returncode, 1)
        self.assertEqual(self.get(), "committed\n")
        self.assertEqual(self.run_it("exit 7").returncode, 7)
        self.assertEqual(self.run_it("true", "no-such-file").returncode, 1)
        script = os.path.join(HERE, "unchanged.sh")
        for args in ([], ["a"], ["--", "true"], ["api types.ts", "--"]):
            self.assertEqual(subprocess.run([BASH, script, *args], capture_output=True, cwd=self.tmp).returncode, 2, args)

    def test_no_step_needs_git_to_run(self):
        # a step that calls git must ask for .git first: the build machine's tree has none
        for sid, d in CFG["step"].items():
            for m in re.finditer(r"\bgit (?:diff|status|log|show|rev-parse|ls-files)\b", d["cmd"]):
                self.assertRegex(d["cmd"][: m.start()], r"\[ ! -e \.\./\.git \] \|\| $", f"{sid}: {m.group(0)}")
        self.assertIn("unchanged.sh src/lib/api-types.ts -- npm run types", CFG["step"]["ui-static"]["cmd"])


def commit_history(tree, commits=2):
    """Make `tree` a checkout with `commits` commits and origin/main at the last one."""
    env = clean_env(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")
    steps = [["init", "-q"], ["add", "-A"]] + [["commit", "-q", "--allow-empty", "-m", "x"]] * commits + [["update-ref", "refs/remotes/origin/main", "HEAD"]]
    for args in steps:
        subprocess.run(["git", *args], cwd=tree, check=True, env=env, capture_output=True)


def stub_programs(tmp):
    """A PATH on which every program a step needs exists and does nothing, `bash` included: run_step runs each
    command as `bash -c`, so an emitted script runs to its end without building anything."""
    stub = os.path.join(tmp, "stub-programs")
    os.makedirs(stub)
    for name in {"bash"} | {n for d in CFG["step"].values() for n in d.get("needs", [])}:
        path = os.path.join(stub, name)
        with open(path, "w") as f:
            f.write("#!/bin/sh\nexit 0\n")
        os.chmod(path, 0o755)
    return stub + os.pathsep + os.environ["PATH"]


ACCEPT_ALL = {"GATE_ALLOW_SKIP": "1", "GATE_ALLOW_NO_GIT": "1", "GATE_FOR_ACCEPT_OVERRIDE": "1"}


@unittest.skipUnless(BASH, "needs bash")
class TestTheGateBeforeARelease(unittest.TestCase):
    """REQ: DOC-006 (ADR-316) — the full gate runs when nothing differs from the base, and a release accepts no skip."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = os.path.join(self._dir.name, "tree")
        os.makedirs(self.tmp)
        copied_tree(self.tmp)
        self.path = stub_programs(self._dir.name)

    def tearDown(self):
        self._dir.cleanup()

    def checkout_with_no_diff(self):
        commit_history(self.tmp)

    def cli(self, *args):
        script = os.path.join(self.tmp, "tools", "gate", "gate_for.py")
        return subprocess.run([sys.executable, "-I", script, *args], capture_output=True, text=True, cwd=self.tmp, env=clean_env())

    def run_script(self, script, **env):
        return subprocess.run([BASH], input=script, capture_output=True, text=True, cwd=self.tmp, env=clean_env(PATH=self.path, **env))

    def assert_ran_everything(self, r, script):
        full = plan([], files_unknown=True)
        for sid in ids(full):
            if not full.step_def(sid).get("manual"):
                self.assertIn(f"RC_{re.sub(r'[^A-Za-z0-9_]', '_', sid)}=0", r.stdout, sid)

    def test_no_diff_emits_and_runs_the_whole_gate(self):
        self.checkout_with_no_diff()
        for flag in ("--full", "--release"):
            made = self.cli(flag, "--emit-script")
            self.assertEqual(made.returncode, 0, (flag, made.stderr))
            r = self.run_script(made.stdout)
            self.assertEqual(r.returncode, 0, (flag, r.stdout + r.stderr))
            self.assert_ran_everything(r, made.stdout)
            self.assertIn("RC_bench_py_tests=0", r.stdout)
            self.assertIn("RC_test_ws=0", r.stdout)
        d = json.loads(self.cli("--full", "--json").stdout)
        self.assertEqual((d["mode"], d["files_unknown"], d["release"], d["files"]), ("full", True, False, []))
        text = self.cli("--full").stdout
        self.assertIn("PLAN: FULL GATE", text)
        self.assertIn("no file changed against origin/main", text)
        self.assertEqual(self.cli("--full", "--allow-empty").returncode, 0)

    def test_no_diff_is_still_an_error_for_a_narrow_plan(self):
        self.checkout_with_no_diff()
        for args in ([], ["--json"], ["--security"]):
            r = self.cli(*args)
            self.assertEqual(r.returncode, 3, (args, r.stdout))
            self.assertIn("no changes", r.stderr)
        r = self.cli("--emit-script")
        self.assertEqual(r.returncode, 3)
        self.assertEqual(self.run_script(r.stdout).returncode, 3)

    @unittest.skipUnless(shutil.which("make"), "needs make")
    def test_make_prints_a_script_and_nothing_before_it(self):
        self.checkout_with_no_diff()
        plain = {k: v for k, v in clean_env().items() if k not in ("MAKEFLAGS", "MAKELEVEL", "MFLAGS")}
        nested = dict(plain, MAKEFLAGS="w", MAKELEVEL="1")  # make calling make: the caller turns the lines off
        for env, flags in ((plain, []), (nested, ["-s", "--no-print-directory"])):
            for target in ("gate-full-script", "gate-release-script"):
                r = subprocess.run(["make", *flags, target], cwd=self.tmp, capture_output=True, text=True, env=env)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(r.stdout.startswith("#!/usr/bin/env bash"), (target, r.stdout[:200]))
        self.assertIn("release gate", r.stdout)

    def test_the_release_script_without_git_is_never_green(self):
        made = self.cli("--release", "--emit-script")
        self.assertEqual(made.returncode, 0, made.stderr)
        for env in ({}, ACCEPT_ALL):
            r = self.run_script(made.stdout, **env)
            self.assertEqual(r.returncode, 3, (env, r.stdout[-2000:]))
            self.assertEqual(r.stdout.strip().splitlines()[-1], "GATE_FOR_OVERALL=3 (release gate)")
            self.assertIn("SKIPPED_NO_GIT: tracked_files i18n_previous", r.stdout)
            self.assertIn("GATE_ALLOW_NO_GIT has no effect here", r.stdout)
            self.assertNotIn("ACCEPTED", r.stdout)
        # the same tree, the full gate that is not a release's: accepted, and the last line says what it is not
        r = self.run_script(self.cli("--full", "--emit-script").stdout, GATE_ALLOW_NO_GIT="1")
        self.assertEqual(r.returncode, 0, r.stdout[-2000:])
        last = r.stdout.strip().splitlines()[-1]
        self.assertIn("ACCEPTED NO GIT", last)
        self.assertIn("not a release gate", last)

    def test_the_release_script_accepts_no_skipped_step_and_no_override(self):
        cfg = {"policy": {"rustflags": "-D warnings"}, "step": {
            "one": {"tier": "T0", "cmd": "echo hi", "why": "x"},
            "two": {"tier": "T0", "cmd": "echo no", "needs": ["no-such-program-xyz"], "why": "x"}}}
        for skipped, narrowing in ((True, False), (False, True)):
            p = g.Plan(cfg)
            p.add("one", "R", "t")
            if skipped:
                p.add("two", "R", "t")
            p.narrowing_override = narrowing
            p.release = True
            r = self.run_script(g.render_script(p), **ACCEPT_ALL)
            self.assertEqual(r.returncode, 3, (skipped, narrowing, r.stdout))
            self.assertNotIn("ACCEPTED", r.stdout)

    def test_release_takes_no_file_list_and_needs_no_base(self):
        for args in (["--files", "docs/x.md"], ["--base", "HEAD"], ["--committed"]):
            r = self.cli("--release", *args)
            self.assertEqual(r.returncode, 2, args)
            self.assertIn("--release", r.stderr)
            made = self.cli("--release", "--emit-script", *args)
            self.assertEqual(self.run_script(made.stdout).returncode, 2, args)
        # a checkout that never fetched origin/main still gets the whole gate
        subprocess.run(["git", "init", "-q"], cwd=self.tmp, check=True, env=clean_env())
        r = self.cli("--release", "--emit-script")
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_the_documents_name_the_release_script_and_the_variable(self):
        for parts in (("docs", "releasing.md"), ("bench", "README.md"), ("site", "dev-gates.html")):
            text = read(*parts)
            self.assertIn("gate-release-script", text, parts)
            self.assertIn("GATE_ALLOW_NO_GIT", text, parts)


SCRIPT_TARGETS = (["gate-full-script"], ["gate-release-script"], ["gate-for", "ARGS=--emit-script"], ["gate-for", "ARGS=--full --emit-script"])


@unittest.skipUnless(BASH and shutil.which("make"), "needs bash and make")
class TestABrokenPlanner(unittest.TestCase):
    """REQ: DOC-006 — `make ... | bash` is never green when the planner dies before it can write a script."""

    def setUp(self):
        self._dir = tempfile.TemporaryDirectory()
        self.tmp = os.path.join(self._dir.name, "tree")
        os.makedirs(self.tmp)
        copied_tree(self.tmp)
        self.planner = os.path.join(self.tmp, "tools", "gate", "gate_for.py")
        with open(self.planner, encoding="utf-8") as f:
            self.source = f.read()
        self.env = {k: v for k, v in clean_env().items() if k not in ("MAKEFLAGS", "MAKELEVEL", "MFLAGS")}

    def tearDown(self):
        self._dir.cleanup()

    def make(self, args, path=None):
        env = self.env if path is None else dict(self.env, PATH=path)
        return subprocess.run([shutil.which("make"), *args], cwd=self.tmp, capture_output=True, text=True, env=env)

    def assert_not_green(self, what, path=None):
        for args in SCRIPT_TARGETS:
            r = self.make(args, path)
            self.assertNotEqual(r.returncode, 0, (what, args, r.stdout[-500:]))
            piped = subprocess.run([BASH], input=r.stdout, capture_output=True, text=True, cwd=self.tmp, env=self.env, timeout=60)
            self.assertNotEqual(piped.returncode, 0, (what, args, r.stdout[-500:]))
            self.assertNotIn("=== STEP", piped.stdout)

    def test_a_planner_that_cannot_run_gives_a_failing_script(self):
        broken = {
            "a conflict marker": self.source.replace("\nimport argparse\n", "\n<<<<<<< ours\nimport argparse\n"),
            "an empty file": "",
            "cut off before main": self.source[: self.source.index('\nif __name__ == "__main__":\n    sys.dont_write_bytecode')],
            "a failure at import": "raise ImportError('x')\n" + self.source.replace("from __future__", "# "),
            "exit 0 and half a script": "print('#!/usr/bin/env bash')\n",
        }
        for what, text in broken.items():
            self.assertNotEqual(text, self.source, what)
            with open(self.planner, "w", encoding="utf-8") as f:
                f.write(text)
            self.assert_not_green(what)
            r = self.make(["gate-for", "ARGS=--json"])
            if what in ("a conflict marker", "a failure at import"):
                self.assertNotEqual(r.returncode, 0, what)

    def test_no_python_or_an_old_one_gives_a_failing_script(self):
        stub = os.path.join(self._dir.name, "old")
        os.makedirs(stub)
        self.assert_not_green("no python3", stub)
        with open(os.path.join(stub, "python3"), "w") as f:
            f.write("#!/bin/sh\necho 'gate_for.py needs Python 3.11 or newer' >&2\nexit 2\n")
        os.chmod(os.path.join(stub, "python3"), 0o755)
        self.assert_not_green("an old python3", stub)

    def test_the_json_plan_is_json(self):
        r = self.make(["gate-for", "ARGS=--files docs/running/blocking.md --json"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["mode"], "narrow")
        r = self.make(["gate-for", "ARGS=--files docs/running/blocking.md"])
        self.assertTrue(r.stdout.startswith("gate-for:"), r.stdout[:200])

    def test_the_release_step_saves_the_script_before_it_runs_it(self):
        self.assertIn("make gate-release-script > /tmp/gate.sh && bash /tmp/gate.sh", read("docs", "releasing.md"))


if __name__ == "__main__":
    unittest.main(verbosity=2)
