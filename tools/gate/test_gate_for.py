#!/usr/bin/env python3
"""REQ: DOC-006 (ADR-313, Proposed) — tests for tools/gate/gate_for.py and for the map it reads.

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
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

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


def tracked():
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    return [p for p in out.split("\0") if p and os.path.exists(os.path.join(ROOT, p))]


def plan(files, **kw):
    return g.make_plan(files, CFG, GRAPH, RULES, **kw)


def ids(p, level="R"):
    return [s.id for s in p.ordered(level)]


def cmds(p, level="R"):
    return {s.id: p.command(s) for s in p.ordered(level)}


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

    def test_removing_a_rule_makes_the_completeness_check_fail(self):
        mutated = dict(CFG)
        mutated["rule"] = [r for r in CFG["rule"] if r["id"] != "presets"]
        rules = g.Rules(mutated)
        self.assertTrue([p for p in tracked() if p.startswith("presets/") and rules.classify(p) is None])

    def test_the_policy_matches_the_documents(self):
        self.assertIs(CFG["policy"]["release_narrowed"], False, "the release and CI are never narrowed (ADR-313)")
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

    def test_gate_fast_steps_start_cheap_and_end_with_clippy(self):
        fast = [s for s, _, _ in g.fast_steps(CFG)]
        self.assertEqual(fast[0], "fmt")
        self.assertEqual(fast[-1], "clippy-ws")
        self.assertLess(fast.index("trace"), fast.index("guard-clu004"))
        self.assertLess(fast.index("ui-install"), fast.index("ui-i18n"))
        self.assertLess(fast.index("ui-i18n"), fast.index("guard-clu004"))
        self.assertLess(fast.index("guard-crypto"), fast.index("clippy-ws"))
        t0 = [s for s, _, _ in g.fast_steps(CFG, "T0")]
        self.assertNotIn("clippy-ws", t0)
        self.assertNotIn("guard-clu004", t0)


CFG_CI_TEXT = list(CFG["ci_only"])


class TestMapping(unittest.TestCase):
    """What a plan holds for each kind of change."""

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
        self.assertNotIn("bench-smoke", ids(plan(test_only)))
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

    def test_spec_requirements_agents_workflows_and_release_tooling_escalate(self):
        for f in ("spec/01-requirements.md", "AGENTS.md", ".github/workflows/ci.yml", ".github/dependabot.yml", "deploy/release/preflight.sh"):
            self.assertEqual(plan([f]).mode, "full", f)
        for f in ("spec/10-roadmap-and-tasks.md", "spec/11-decisions.md", "CONTRIBUTING.md", "site/dev-gates.html", "docs/releasing.md"):
            self.assertEqual(plan([f]).mode, "narrow", f)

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
            subprocess.run(["git", "init", "-q"], cwd=tmp, check=True)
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
