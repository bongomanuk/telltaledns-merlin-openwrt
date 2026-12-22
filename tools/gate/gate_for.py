#!/usr/bin/env python3
"""REQ: DOC-006 (ADR-314) — which checks a change needs: the selector behind `make gate-for`.

Reads the files a branch changed (`git diff <base>...HEAD` plus the working tree, or the files given),
matches each against the rules of `tools/gate/map.toml` and prints the tiers and tools a round of work
needs: REQUIRED steps, ADVISORY ones, and why each was selected. The crates to lint and test are the
changed ones plus their reverse dependencies (read from the Cargo.toml files), plus the Rust tests that
read a changed file from outside their crate (the map's [[reader]] entries, checked against a scan of
crates/). The plan is the FULL gate when something escalates (a manifest or the lock file, a hot-path
or shared crate's source, spec/01, AGENTS.md, a workflow, the release tooling, too many crates) or when
a path no rule matches: an unmapped path always means the full gate. The release and CI are never
narrowed. A round of work (one branch) runs the REQUIRED steps of its plan and no more; the full gate
runs on the integration tree before anything is pushed to main, before a release, and when the plan
escalates (ADR-315).
`--full` runs it whatever the diff is, an empty one included (every step a change could require is then
in). `--release` is the full gate before a release: the same every step, and its script accepts no skip.

A source tree without .git (what a build machine is sent): `--files` plans as in a checkout, `--full`
plans with the changed files unknown (every step a change could require is in), and a plan from
"the changed files" is an error. git is never asked about such a tree, so a repository above it
cannot answer for it.

Usage: python3 -I tools/gate/gate_for.py [options]
  --base REF         what to compare with (default: the map's `origin/main`); not fetched for you
  --committed        ignore uncommitted and untracked files
  --files F [F ...]  plan for these paths instead of asking git
  --json             the plan as JSON            --emit-script   shell commands, one run_step each
  --with-advisory    also put the advisory steps in the script
  --full             the plan for the full gate   --security     one level up: the whole Rust set and deny
  --release          the full gate before a release: every step, and no variable accepts a skip
  --hot-path MODE    src | any | off: override the map's `hot_path_escalates` (to see what a narrow plan would be)
  --list-fast [--tier T0]   the steps `make gate-fast` runs (id, needs, command), in order
  --get KEY          print a [policy] value (rustflags, base)
"""
import argparse
import json
import os
import posixpath
import re
import shlex
import subprocess
import sys


def python_problem(version=None):
    """What to tell someone whose Python is older than 3.11, which added tomllib, or None."""
    have = tuple((version or sys.version_info)[:2])
    return None if have >= (3, 11) else "gate_for.py needs Python 3.11 or newer (this is Python {}.{}): try python3.11".format(*have)


if __name__ == "__main__" and python_problem():
    print(python_problem(), file=sys.stderr)
    sys.exit(2)

import tomllib  # noqa: E402  (after the check above, so an older Python gets a line, not a traceback)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
MAP = os.path.join(HERE, "map.toml")
TIERS = ["T0", "T1", "T2", "T3", "T4", "T5"]
TEST_DIRS = {"tests", "testdata", "fixtures", "benches", "examples"}


# --- the map ------------------------------------------------------------------------------------


def load_map(path=MAP):
    with open(path, "rb") as f:
        return tomllib.load(f)


def glob_re(glob):
    """A path glob as a regular expression: `*` and `?` stay inside a segment, `**` crosses them,
    and `**/` also matches nothing (so `a/**/b` matches `a/b`)."""
    out, i = [], 0
    while i < len(glob):
        if glob.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def glob_match(glob, path):
    return glob_re(glob).match(path) is not None


class Rules:
    """The map's [[rule]] entries in order. A path takes ALL the rules whose globs fit it (their steps are
    unioned, so a later, stricter rule is never hidden by an earlier one), up to and including the first
    rule with `final = true`."""

    def __init__(self, cfg):
        self.rules = [(r, [glob_re(g) for g in r["globs"]]) for r in cfg.get("rule", [])]

    def match_all(self, path):
        out = []
        for rule, res in self.rules:
            if any(r.match(path) for r in res):
                out.append(rule)
                if rule.get("final"):
                    break
        return out

    def classify(self, path):
        """The first rule that fits, or None (see match_all for the rules a plan uses)."""
        found = self.match_all(path)
        return found[0] if found else None


def crate_of(path):
    """The crate a path under crates/ belongs to, or None."""
    parts = path.split("/")
    return parts[1] if len(parts) >= 3 and parts[0] == "crates" else None


def is_test_only(path):
    """True for a file only tests, benchmarks, examples or fixtures use, so it is not in the binary."""
    parts = path.split("/")
    if any(p in TEST_DIRS for p in parts[:-1]):
        return True
    stem = parts[-1].rsplit(".", 1)[0]
    return stem == "tests" or stem.startswith("test_") or stem.endswith(("_tests", "_test"))


def is_crate_src(path):
    """A non-test file under crates/<c>/src, or a crate's build.rs: what the shipped binary is made of."""
    parts = path.split("/")
    if crate_of(path) is None or is_test_only(path):
        return False
    return parts[2] == "src" or (len(parts) == 3 and parts[2] == "build.rs")


# --- the crate graph ----------------------------------------------------------------------------


class Graph:
    """Workspace crates and what each depends on (dependencies, dev- and build-dependencies)."""

    def __init__(self, deps, fuzz_deps=()):
        self.deps = {k: set(v) for k, v in deps.items()}
        self.names = set(self.deps)
        # The workspace crates the fuzz crate (outside the workspace, fuzz/Cargo.toml) depends on.
        self.fuzz_deps = set(fuzz_deps) & self.names

    def fuzz_reach(self):
        """The crates whose source the fuzz crate compiles: its dependencies and what they depend on."""
        out, todo = set(), list(self.fuzz_deps)
        while todo:
            c = todo.pop()
            if c not in out:
                out.add(c)
                todo += list(self.deps.get(c, ()))
        return out

    @classmethod
    def from_repo(cls, root=ROOT):
        manifests = {}
        crates_dir = os.path.join(root, "crates")
        for d in sorted(os.listdir(crates_dir)):
            p = os.path.join(crates_dir, d, "Cargo.toml")
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    manifests[d] = tomllib.load(f)
        names = {m["package"]["name"] for m in manifests.values()}
        deps = {}
        for m in manifests.values():
            found = set()
            tables = [m]
            tables += [t for t in m.get("target", {}).values() if isinstance(t, dict)]
            for t in tables:
                for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                    for key, val in t.get(kind, {}).items():
                        name = val.get("package", key) if isinstance(val, dict) else key
                        if name in names:
                            found.add(name)
            deps[m["package"]["name"]] = found
        fuzz = set()
        fuzz_toml = os.path.join(root, "fuzz", "Cargo.toml")
        if os.path.isfile(fuzz_toml):
            with open(fuzz_toml, "rb") as f:
                fm = tomllib.load(f)
            for kind in ("dependencies", "dev-dependencies", "build-dependencies"):
                for key, val in fm.get(kind, {}).items():
                    name = val.get("package", key) if isinstance(val, dict) else key
                    if name in names:
                        fuzz.add(name)
        return cls(deps, fuzz)

    def reverse_closure(self, crates):
        """The crates, and every crate that depends on one of them, directly or not."""
        out = {c for c in crates if c in self.names}
        grew = True
        while grew:
            grew = False
            for name, ds in self.deps.items():
                if name not in out and ds & out:
                    out.add(name)
                    grew = True
        return out


# --- what reads what: the scan of crates/ ---------------------------------------------------------

_INCLUDE = re.compile(r'include_(?:str|bytes)!\(\s*"([^"]+)"')
_MANIFEST = "CARGO_MANIFEST_DIR"
_LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')
_PATHISH = re.compile(r"^[A-Za-z0-9_./-]+$")
_TOP = re.compile(
    r'"((?:docs|presets|deploy|ui|spec|site|fuzz|bench|\.github)/[^"\s{}]*|Cargo\.(?:toml|lock)|AGENTS\.md|README\.md|CONTRIBUTING\.md)"'
)


def scan_reads(root=ROOT):
    """Every read of a file outside its own crate that a Rust file under crates/ makes with
    include_str!/include_bytes! or a CARGO_MANIFEST_DIR join: a list of dicts (file, crate, target).
    A file that reads the whole repository or crates/ also gets one entry for each repository path
    its string literals name."""
    reads = []
    for dp, dn, fn in os.walk(os.path.join(root, "crates")):
        dn.sort()
        for name in sorted(fn):
            if not name.endswith(".rs"):
                continue
            p = os.path.relpath(os.path.join(dp, name), root).replace(os.sep, "/")
            crate = crate_of(p)
            cdir = "crates/" + crate
            with open(os.path.join(root, p), encoding="utf-8", errors="replace") as f:
                text = f.read()
            targets = []
            for m in _INCLUDE.finditer(text):
                lit = m.group(1)
                if lit.startswith(("../", "./")):
                    targets.append(posixpath.normpath(posixpath.join(posixpath.dirname(p), lit)))
            for m in re.finditer(_MANIFEST, text):
                start = m.end() + 1
                end = text.find(";", start)
                window = text[start : min(end if end != -1 else start + 400, start + 400)]
                cur, moved = cdir, False
                for lit in _LITERAL.finditer(window):
                    piece = lit.group(1)
                    if not _PATHISH.match(piece):
                        break
                    if piece.startswith("../") or piece == "..":
                        moved = True
                    elif not (moved or "/" in piece or "." in piece):
                        continue
                    cur = posixpath.normpath(posixpath.join(cur, piece))
                targets.append(cur)
            targets = [t for t in targets if t != cdir and not t.startswith(cdir + "/")]
            if any(t in (".", "crates") for t in targets):
                targets += [m.group(1) for m in _TOP.finditer(text)]
            for t in sorted(set(targets)):
                reads.append({"file": p, "crate": crate, "target": t})
    return reads


def reader_covers(entry, read):
    """Does a [[reader]] test entry run the test that reads `read` (see scan_reads)? A crate-level
    entry covers every test of the crate; a `test` covers that integration test; a `filter` must be a
    part of the reading file's module path (how libtest matches it)."""
    if entry["crate"] != read["crate"]:
        return False
    if "test" in entry:
        return read["file"].startswith(f"crates/{read['crate']}/tests/{entry['test']}")
    if "filter" in entry:
        module = read["file"].rsplit(".", 1)[0]
        return entry["filter"].replace("::", "/") in module
    return True


def unexplained_reads(cfg, reads, graph, rules=None):
    """The reads of `reads` the map does not account for: no [[reader]] entry names the file for the
    reading crate and file, the read is not exempt, and the file is not itself an escalation."""
    rules = rules or Rules(cfg)
    exempt = set(cfg.get("scan", {}).get("exempt", []))
    problems = []
    for read in reads:
        t = read["target"]
        owner = crate_of(t + "/x") if t.startswith("crates/") else None
        if t in exempt or (t.startswith("crates/") and owner not in graph.names):
            continue
        if any(r.get("escalate") for r in rules.match_all(t)):
            continue
        ok = False
        for rd in cfg.get("reader", []):
            if any(glob_match(g, t) or glob_match(g, t + "/x") for g in rd["globs"]):
                if any(reader_covers(e, read) for e in rd["tests"]):
                    ok = True
                    break
        if not ok:
            problems.append(f"{read['file']} reads {t}: no [[reader]] entry for it covers this test")
    return problems


# --- the changed files ----------------------------------------------------------------------------


class GitError(Exception):
    pass


def is_checkout(root=ROOT):
    """Does `root` itself hold .git (a directory, or the file of a worktree)? git's own search is not used:
    it would answer from a repository above a copied tree."""
    return os.path.exists(os.path.join(root, ".git"))


def _git(root, *args):
    r = subprocess.run(["git", *args], cwd=root, capture_output=True, text=True)
    if r.returncode != 0:
        raise GitError((r.stderr or r.stdout).strip() or f"git {' '.join(args)} failed")
    return r.stdout


def changed_files(base, root=ROOT, committed_only=False):
    """(paths, info): the files changed since the merge base with `base` (committed), and, unless
    `committed_only`, the ones changed or new in the working tree. Deleted files count; a rename is
    its two paths."""
    if not is_checkout(root):
        raise GitError(f"{root} is not a git checkout (no .git), so the changed files cannot be read: pass --files F..., or --full for the whole gate")
    try:
        _git(root, "rev-parse", "--verify", "--quiet", base + "^{commit}")
    except GitError:
        raise GitError(f"{base} is not a known commit: run `git fetch origin` (gate-for never fetches) or pass --base")
    paths = set(_git(root, "diff", "--name-only", "--no-renames", f"{base}...HEAD").splitlines())
    committed = len(paths)
    if not committed_only:
        out = _git(root, "status", "--porcelain=v1", "-z", "-uall")
        parts = out.split("\0")
        i = 0
        while i < len(parts):
            entry = parts[i]
            i += 1
            if len(entry) < 4:
                continue
            code, path = entry[:2], entry[3:]
            paths.add(path)
            if "R" in code or "C" in code:  # the original path follows
                if i < len(parts) and parts[i]:
                    paths.add(parts[i])
                i += 1
    info = {
        "base": base,
        "base_sha": _git(root, "rev-parse", "--short", base).strip(),
        "head_sha": _git(root, "rev-parse", "--short", "HEAD").strip(),
        "committed": committed,
        "uncommitted": len(paths) - committed,
    }
    return sorted(paths), info


# --- the plan -------------------------------------------------------------------------------------


class Sel:
    """Why a step is in the plan."""

    def __init__(self, sid, level, reason, files=()):
        self.id = sid
        self.level = level
        self.reasons = [reason]
        self.files = set(files)

    def add(self, level, reason, files=()):
        if level == "R":
            self.level = "R"
        if reason not in self.reasons:
            self.reasons.append(reason)
        self.files |= set(files)


class Plan:
    def __init__(self, cfg):
        self.cfg = cfg
        self.mode = "narrow"
        self.files = []
        self.info = {}
        self.escalations = []
        self.unmapped = []
        self.direct = []
        self.reverse = []
        self.test_set = []
        self.clippy_set = []
        self.whole_workspace = False
        self.hot_src = []
        self.sel = {}
        self.dynamic = {}  # id -> step definition made for a reader or the like
        self.ci = []
        self.notes = []
        self.narrow_ids = []
        self.overrides = []  # what the command line changed from a plain `make gate-for` (shown, never hidden)
        self.files_unknown = False  # a full plan made with no list of changed files to go by
        self.release = False  # the gate before a release: its script accepts no skip
        self.narrowing_override = False  # an override that can turn a full plan into a narrow one

    def step_def(self, sid):
        return self.dynamic.get(sid) or self.cfg["step"][sid]

    def add(self, sid, level, reason, files=()):
        if sid in self.sel:
            self.sel[sid].add(level, reason, files)
        else:
            self.sel[sid] = Sel(sid, level, reason, files)

    def order_key(self, sid):
        d = self.step_def(sid)
        names = list(self.cfg["step"])
        idx = names.index(sid) if sid in names else len(names) + list(self.dynamic).index(sid)
        return (TIERS.index(d["tier"]), idx)

    def ordered(self, level=None):
        ids = sorted(self.sel, key=self.order_key)
        return [self.sel[i] for i in ids if level is None or self.sel[i].level == level]

    def command(self, sel):
        """The step's command with its tokens filled in."""
        cmd = self.step_def(sel.id)["cmd"]
        crates = "--workspace" if self.whole_workspace else " ".join(f"-p {c}" for c in self.test_set)
        clippy = "--workspace" if self.whole_workspace else " ".join(f"-p {c}" for c in self.clippy_set)
        files = sorted(sel.files)
        uifiles = sorted(f[3:] if f.startswith("ui/") else f for f in files)
        if sel.id == "clippy":
            cmd = cmd.replace("{crates}", clippy)
        cmd = cmd.replace("{crates}", crates)
        cmd = cmd.replace("{files}", " ".join(shlex.quote(f) for f in files))
        return cmd.replace("{ui_files}", " ".join(shlex.quote(f) for f in uifiles))


def make_plan(files, cfg, graph, rules=None, hot_path=None, security=False, force_full=False, files_unknown=False):
    """The plan for a change of `files` (see the module docstring). `files_unknown`: there is no list of
    changes to go by, so the plan is the full gate plus every step some change could require."""
    force_full = force_full or files_unknown
    policy = cfg["policy"]
    rules = rules or Rules(cfg)
    hot = set(policy["hot_path_crates"])
    shared = set(policy["shared_crates"])
    hot_mode = hot_path or policy["hot_path_escalates"]
    plan = Plan(cfg)
    plan.files = sorted(set(files))

    direct, src_direct, rs_changed = set(), set(), set()
    hot_any, src_files = [], []
    reader_hits = []  # (reader, matching test entries, file)
    for f in plan.files:
        matched = rules.match_all(f)
        if not matched:
            plan.unmapped.append(f)
            continue
        for rule in matched:
            if rule.get("escalate"):
                plan.escalations.append({"rule": rule["id"], "reason": rule["escalate"], "files": [f]})
            why = rule.get("why", "")
            for sid in rule.get("r", []):
                plan.add(sid, "R", f"rule {rule['id']}: {why or 'a file it covers changed'}", [f])
            for sid in rule.get("a", []):
                plan.add(sid, "A", f"rule {rule['id']}: {why or 'a file it covers changed'}", [f])
            for c in rule.get("ci", []):
                if c not in plan.ci:
                    plan.ci.append(c)
            if rule.get("crate_from_path"):
                c = crate_of(f)
                if c not in graph.names or c not in cfg.get("crate", {}):
                    plan.unmapped.append(f)
                    continue
                direct.add(c)
                test_only = is_test_only(f)
                if not test_only:
                    src_direct.add(c)
                if f.endswith(".rs") or posixpath.basename(f) == "build.rs":
                    rs_changed.add(c)
                if c in shared:
                    plan.escalations.append({"rule": "shared-crate", "reason": f"{c} is shared: everything depends on it", "files": [f]})
                if c in hot:
                    hot_any.append(f)
                    if not test_only:
                        plan.hot_src.append(f)
                if is_crate_src(f):
                    src_files.append(f)
                    if c in graph.fuzz_reach() and not test_only:
                        plan.add("fuzz-check", "R", f"crate {c} is built by the fuzz crate (fuzz/Cargo.toml), and no CI job builds it", [f])
                cc = cfg["crate"][c]
                for sid in cc.get("r", []):
                    plan.add(sid, "R", f"crate {c} changed: {cc.get('why', '')}", [f])
                for sid in cc.get("a", []):
                    plan.add(sid, "A", f"crate {c} changed: {cc.get('why', '')}", [f])
                if is_crate_src(f):
                    for sid in cc.get("src_r", []):
                        plan.add(sid, "R", f"source of crate {c} changed: {cc.get('why', '')}", [f])
                for ci in cc.get("ci", []):
                    if ci not in plan.ci:
                        plan.ci.append(ci)
        for rd in cfg.get("reader", []):
            if any(glob_match(g, f) for g in rd["globs"]):
                reader_hits.append((rd, f))

    for sid in policy["always"]:
        plan.add(sid, "R", "tier 0: every change gets the cheap checks")
    for sid in policy["src_steps"] if src_files else []:
        plan.add(sid, "R", "a non-test file under crates/*/src changed: " + ", ".join(sorted(src_files)[:3]) + (" ..." if len(src_files) > 3 else ""), src_files)

    # Escalations that come from the crates.
    if hot_mode == "src" and plan.hot_src:
        plan.escalations.append({"rule": "hot-path", "reason": "source of a hot-path crate changed (AGENTS.md rule 4)", "files": sorted(plan.hot_src)})
    elif hot_mode == "any" and hot_any:
        plan.escalations.append({"rule": "hot-path", "reason": "a file of a hot-path crate changed (AGENTS.md rule 4)", "files": sorted(hot_any)})
    if len(direct) > policy["max_changed_crates"]:
        plan.escalations.append({"rule": "many-crates", "reason": f"{len(direct)} crates changed (more than {policy['max_changed_crates']})", "files": []})
    if plan.unmapped:
        plan.escalations.append({"rule": "unmapped", "reason": "a path no rule of tools/gate/map.toml matches: unmapped always means the full gate", "files": sorted(plan.unmapped)})
    if hot_any:  # rule 4 says "touches": tests and benches too, not only what ships (ADR-315: no full gate per round covers it)
        plan.add("bench-smoke", "R", "a file of a hot-path crate changed: AGENTS.md rule 4 (make bench-smoke; a claim needs the same-binary comparison)", hot_any)

    # Crates to lint and test.
    reverse_of = graph.reverse_closure(src_direct) - direct
    test_set = set(direct) | graph.reverse_closure(src_direct)
    if src_direct:
        test_set |= set(policy["always_test_crates"])
    clippy = set(rs_changed) | graph.reverse_closure(rs_changed)
    if rs_changed:
        clippy |= set(policy["always_test_crates"])
    for rd, f in reader_hits:
        for e in rd["tests"]:
            whole = "filter" not in e and "test" not in e
            if whole:
                test_set.add(e["crate"])
            if rd.get("embedded"):  # compiled into the crate: the crates that depend on it see the change
                test_set |= graph.reverse_closure({e["crate"]}) - ({e["crate"]} if not whole else set())
                test_set |= set(policy["always_test_crates"])
    if security:
        test_set, clippy = set(graph.names), set(graph.names)
        plan.add("deny", "R", "security fix: one level up from the area's tiers (the whole Rust set and cargo deny)")
        plan.notes.append("security fix: add a mutation proof (the new test fails with the fix removed) and have a reviewer read this plan")
    plan.direct = sorted(direct)
    plan.reverse = sorted(reverse_of)
    plan.test_set = sorted(test_set)
    plan.clippy_set = sorted(clippy)
    plan.whole_workspace = bool(graph.names) and test_set == graph.names

    if clippy:
        plan.add("clippy-ws" if clippy == graph.names else "clippy", "R", "Rust source or tests changed in " + ", ".join(sorted(rs_changed)) + (": the crates that depend on them are linted too" if len(clippy) > len(rs_changed) else ""))
    if test_set:
        plan.add("test-ws" if plan.whole_workspace else "test", "R", "crates changed: " + ", ".join(sorted(direct)) if direct else "a file a Rust test reads changed")
    # Reader tests: by name, when their crate is not tested whole already.
    for rd, f in reader_hits:
        for e in rd["tests"]:
            if e["crate"] in test_set:  # the whole crate is tested already
                continue
            sid ="reader:" + e["crate"] + ":" + e.get("test", e.get("filter", "all"))
            cmd = f"cargo test -p {e['crate']}"
            cmd += f" --test {e['test']}" if "test" in e else ""
            cmd += f" {e['filter']}" if "filter" in e else ""
            plan.dynamic.setdefault(sid, {"tier": "T1", "cmd": cmd, "needs": ["cargo"], "why": "a Rust test reads this file"})
            plan.add(sid, "R", f"{f} is read by a test of {e['crate']} (map [[reader]]; the crate graph does not show it)", [f])
    # The source-scan guards run by name on any Rust change.
    if rs_changed or any(f.startswith("crates/") and f.endswith(".rs") for f in plan.files):
        for sid, d in cfg["step"].items():
            if sid.startswith("guard-"):
                owner = d.get("crate", "telltale")
                if owner in test_set:
                    plan.notes.append(f"{sid} runs inside the tests of {owner}")
                else:
                    plan.add(sid, "R", "any Rust change: this guard reads other crates' source and the crate graph does not show it")
    if plan.whole_workspace:
        for sid in [s for s in plan.sel if s.startswith("guard-")]:
            del plan.sel[sid]

    # The whole Playwright suite covers its specs; a named end-to-end step covers a changed script it runs.
    if "ui-e2e" in plan.sel and plan.sel["ui-e2e"].level == "R":
        for sid in ("ui-e2e-specs", "ui-e2e-i18n"):
            if sid in plan.sel:
                plan.notes.append(f"{sid} is part of the whole Playwright suite (ui-e2e), which is required")
                del plan.sel[sid]
    if "e2e-changed" in plan.sel:
        named = " ".join(cfg["step"][s]["cmd"] for s, v in plan.sel.items() if v.level == "R" and s != "e2e-changed" and s in cfg["step"])
        ci_only = cfg.get("ci_only", {})
        runnable = set()
        for f in plan.sel["e2e-changed"].files:
            if f in ci_only:  # Docker, the internet, sudo, a cluster: only CI runs it, and the plan says so
                plan.ci.append(f"{f}: {ci_only[f]} (left to CI)")
            elif f not in named:
                runnable.add(f)
        plan.sel["e2e-changed"].files = runnable
        if not runnable:
            del plan.sel["e2e-changed"]

    # Prerequisites.
    changed = True
    while changed:
        changed = False
        for sid, s in list(plan.sel.items()):
            for req in plan.step_def(sid).get("requires", []):
                if req not in plan.sel or (s.level == "R" and plan.sel[req].level != "R"):
                    plan.add(req, s.level, f"needed by {sid}")
                    changed = True

    plan.narrow_ids = [s.id for s in plan.ordered("R")]
    if plan.escalations or force_full:
        plan.mode = "full"
        why = "requested" if force_full and not plan.escalations else "escalation: " + "; ".join(sorted({e["rule"] for e in plan.escalations}))
        narrow = plan.sel
        narrow_dynamic = plan.dynamic
        plan.sel = {}
        plan.dynamic = {}
        for sid, d in cfg["step"].items():
            full = d.get("full", False)
            if full is True or (full == "hot" and (plan.hot_src or force_full)):
                plan.add(sid, "R", f"the full gate ({why})")
        changed = True
        while changed:
            changed = False
            for sid, s in list(plan.sel.items()):
                for req in plan.step_def(sid).get("requires", []):
                    if req not in plan.sel:
                        plan.add(req, "R", f"needed by {sid}")
                        changed = True
        plan.whole_workspace = True
        plan.test_set = sorted(graph.names)
        plan.clippy_set = sorted(graph.names)
        # A full plan is a superset of the narrow plan for the same files: advisory and manual steps are kept,
        # and so is every required step the whole-workspace steps do not already cover (bench-py-tests, the
        # hot-path benchmark, a changed end-to-end script no named step runs).
        for sid, s in narrow.items():
            if sid in plan.sel:
                continue
            if s.level == "A" or (sid in cfg["step"] and cfg["step"][sid].get("manual")):
                plan.sel[sid] = s
            elif not _covered_by_full(sid, s, plan, cfg):
                plan.add(sid, "R", f"the full gate holds every step of the narrow plan too ({why})", s.files)
                if sid in narrow_dynamic:
                    plan.dynamic[sid] = narrow_dynamic[sid]
        changed = True
        while changed:
            changed = False
            for sid, s in list(plan.sel.items()):
                for req in plan.step_def(sid).get("requires", []):
                    if req not in plan.sel:
                        plan.add(req, "R", f"needed by {sid}")
                        changed = True
    if files_unknown:
        _add_every_requirable(plan, cfg)
    return plan


def _add_every_requirable(plan, cfg):
    """REQ: DOC-006 (ADR-315) — with no list of changed files a full plan cannot say which of the steps outside
    the full set a change needs (the bench tests, the manual size proxy ...), so it holds every one a rule or a
    crate can ask for. A step that takes the changed files as arguments is left out: the named steps of the full
    set run every script `e2e-changed` would run (it never runs one of [ci_only]), and the whole Playwright suite
    every spec."""
    plan.files_unknown = True
    required = set(cfg["policy"]["always"]) | set(cfg["policy"]["src_steps"]) | {"bench-smoke", "deny"}
    advisory = set()
    for rule in cfg.get("rule", []):
        required |= set(rule.get("r", []))
        advisory |= set(rule.get("a", []))
    for crate in cfg.get("crate", {}).values():
        required |= set(crate.get("r", [])) | set(crate.get("src_r", []))
        advisory |= set(crate.get("a", []))
    why = "there is no list of changes to go by: every step a change could require is in"
    for sid, d in cfg["step"].items():
        level = "R" if sid in required else "A" if sid in advisory else None
        if level is None or sid in plan.sel or _COVERED_BY.get(sid) in plan.sel:
            continue
        if "{files}" in d["cmd"] or "{ui_files}" in d["cmd"]:
            continue
        plan.add(sid, level, why)
    changed = True
    while changed:
        changed = False
        for sid, s in list(plan.sel.items()):
            for req in plan.step_def(sid).get("requires", []):
                if req not in plan.sel:
                    plan.add(req, s.level, f"needed by {sid}")
                    changed = True
    plan.narrow_ids = []  # there is no narrow plan to compare a failure with


# What a full plan runs in place of a narrow step: the whole-workspace step, the whole Playwright suite.
_COVERED_BY = {"clippy": "clippy-ws", "test": "test-ws", "ui-e2e-specs": "ui-e2e", "ui-e2e-i18n": "ui-e2e"}


def _covered_by_full(sid, sel, plan, cfg):
    """Is the narrow step `sid` already done by a step the full plan holds?"""
    held = {i for i, v in plan.sel.items() if v.level == "R"}
    if sid in held or _COVERED_BY.get(sid) in held:
        return True
    if sid.startswith("reader:"):  # a test of one crate: the whole workspace runs it
        return "test-ws" in held
    if sid == "e2e-changed":  # every changed script is run by a named step of the full plan
        text = " ".join(cfg["step"][i]["cmd"] for i in held if i in cfg["step"])
        return all(f in text for f in sel.files)
    return False


def not_run(plan):
    """What a narrow plan leaves out: (label, why) lines, the report line AGENTS.md rule 1 asks for."""
    out = []
    if plan.mode == "narrow":
        left = [sid for sid, d in plan.cfg["step"].items() if d.get("full") and sid not in plan.sel and not sid.startswith("guard-")]
        by = {}
        for sid in left:
            by.setdefault(plan.cfg["step"][sid]["tier"], []).append(sid)
        for tier in TIERS:
            if tier in by:
                out.append((f"{tier}: " + ", ".join(by[tier]), "no rule selected them; `make gate-full-script` on the integration tree runs them, and CI runs them on every push"))
    for c in plan.ci:
        out.append((c, "left to CI or the nightly workflows"))
    out.append(("anything a narrow run can miss", "behaviour across crates the map does not connect, feature unification between -p and --workspace builds, timing only under load, arm64, real IdPs, kind and k3d, the image: the full gate on the integration tree and CI are there to find them, and a miss found there costs a fix and a second full gate (ADR-315)"))
    return out


# --- output ---------------------------------------------------------------------------------------


def _fmt_files(files, n=3):
    files = sorted(files)
    return ", ".join(files[:n]) + (f" and {len(files) - n} more" if len(files) > n else "")


def render_text(plan):
    cfg = plan.cfg
    lines = []
    info = plan.info
    head = f"gate-for: {len(plan.files)} changed file(s)"
    if plan.files_unknown and not info:
        head = "gate-for: every step, whatever changed" if plan.release else "gate-for: the changed files are unknown (no .git)"
    if info:
        head += f" ({info['base']} at {info['base_sha']} ... HEAD at {info['head_sha']}; {info['committed']} committed, {info['uncommitted']} more in the working tree)"
    lines.append(head)
    if plan.overrides:
        lines.append("")
        lines.append("OVERRIDES (this is not what a plain `make gate-for` prints" + (": a narrowing override makes this plan advice for a study, not a round's checks" if plan.narrowing_override else "") + "):")
        lines += [f"  - {o}" for o in plan.overrides]
    lines.append("")
    if plan.mode == "full":
        lines.append("PLAN: FULL GATE (" + ("an escalation applies" if plan.escalations else "asked for") + "; this is `make gate-full-script`)")
        for e in plan.escalations:
            lines.append(f"  - {e['rule']}: {e['reason']}" + (f" [{_fmt_files(e['files'])}]" if e["files"] else ""))
        if plan.files_unknown:
            lines.append("  There is no list of changes to go by, so there is no narrow plan for the shadow log.")
        else:
            lines.append("  Without the escalation the plan would have been (kept for the shadow log): " + ", ".join(plan.narrow_ids))
    else:
        lines.append("PLAN: NARROW (no escalation): run every REQUIRED step; that is the gate of this round of work. The full gate runs on the integration tree before anything is pushed to main, and before a release (ADR-315)")
    if plan.direct or plan.test_set:
        lines.append("")
        lines.append("Rust crates: changed " + (", ".join(plan.direct) or "none"))
        if plan.mode == "narrow":
            lines.append("  reverse dependencies and the binary crate: " + (", ".join(sorted(set(plan.test_set) - set(plan.direct))) or "none"))
            lines.append("  clippy: " + (", ".join(plan.clippy_set) or "none") + "; tests: " + ("the whole workspace" if plan.whole_workspace else ", ".join(plan.test_set)))
    for title, level in (("REQUIRED", "R"), ("ADVISORY (run if time allows, report if skipped)", "A")):
        sels = plan.ordered(level)
        lines.append("")
        lines.append(f"{title}:")
        if not sels:
            lines.append("  none")
        for s in sels:
            d = plan.step_def(s.id)
            tag = " [manual]" if d.get("manual") else ""
            lines.append(f"  {d['tier']}  {s.id}{tag}" + (f"   ({d['est']})" if d.get("est") else ""))
            lines.append(f"      $ {plan.command(s)}")
            if d.get("needs"):
                lines.append("      needs: " + ", ".join(d["needs"]))
            lines.append(f"      why: {d.get('why', '')}")
            for r in s.reasons[:3]:
                lines.append(f"      selected by: {r}" + (f" [{_fmt_files(s.files)}]" if s.files and r == s.reasons[0] and s.files else ""))
    if plan.notes:
        lines.append("")
        lines.append("Notes:")
        lines += [f"  - {n}" for n in plan.notes]
    lines.append("")
    lines.append("NOT RUN, AND WHY (put this in the report):")
    for label, why in not_run(plan):
        lines.append(f"  - {label}: {why}")
    lines.append("")
    lines.append("Times are the strategy's estimates, not measured by this tool.")
    if plan.overrides:
        lines.append("PLAN MADE WITH OVERRIDES (" + "; ".join(plan.overrides) + ")" + (": a narrowing override, so this is not a gate" if plan.narrowing_override else ""))
    return "\n".join(lines) + "\n"


def to_json(plan):
    def step(s):
        d = plan.step_def(s.id)
        return {
            "id": s.id,
            "tier": d["tier"],
            "level": s.level,
            "cmd": plan.command(s),
            "needs": d.get("needs", []),
            "manual": bool(d.get("manual")),
            "why": d.get("why", ""),
            "selected_by": s.reasons,
            "files": sorted(s.files),
        }

    return {
        "version": 1,
        "mode": plan.mode,
        "files_unknown": plan.files_unknown,
        "release": plan.release,
        "overrides": plan.overrides,
        "narrowing_override": plan.narrowing_override,
        "base": plan.info.get("base"),
        "base_sha": plan.info.get("base_sha"),
        "head_sha": plan.info.get("head_sha"),
        "files": plan.files,
        "escalations": plan.escalations,
        "unmapped": sorted(plan.unmapped),
        "crates": {
            "changed": plan.direct,
            "reverse_and_binary": sorted(set(plan.test_set) - set(plan.direct)),
            "clippy": plan.clippy_set,
            "test": plan.test_set,
            "whole_workspace": plan.whole_workspace,
        },
        "hot_path_source": sorted(plan.hot_src),
        "required": [step(s) for s in plan.ordered("R")],
        "advisory": [step(s) for s in plan.ordered("A")],
        "narrow_required_ids": plan.narrow_ids,
        "ci_only": plan.ci,
        "notes": plan.notes,
        "not_run": [{"what": a, "why": b} for a, b in not_run(plan)],
    }


_PRELUDE = """#!/usr/bin/env bash
# Made by tools/gate/gate_for.py --emit-script: {what}.
# Same protocol as the coordinator's gate scripts: one run_step per check, RC_<name>=<rc> lines, and a
# final GATE_FOR_OVERALL. Steps whose program is missing are SKIPPED_<name> (and listed), never silent, and a
# skipped REQUIRED step ends the script non-zero (3) unless the runner accepts it with GATE_ALLOW_SKIP=1.
# It needs no git: run it anywhere inside the source tree. In a tree without .git some checks do less; those are
# SKIPPED_<name> too, and the script ends non-zero (3) unless the runner accepts that with GATE_ALLOW_NO_GIT=1.
set -u
root=$PWD
while [ ! -f "$root/tools/gate/map.toml" ]; do
  if [ -z "$root" ]; then echo "gate-for: no tools/gate/map.toml here or above $PWD: run this script inside the source tree" >&2; exit 2; fi
  root=${{root%/*}}
done
cd "$root" || exit 2
export RUSTFLAGS="{rustflags}"
overall=0
skipped=""
nogit=""
skipped_adv=""
manual=""
run_step() {{ local name=$1; shift; local t0=$SECONDS; echo "=== STEP: $name ==="; "$@"; local rc=$?; echo "RC_${{name}}=${{rc}} ($((SECONDS - t0)) s)"; [ "$rc" -ne 0 ] && overall=1; return $rc; }}
skip_step() {{ echo "=== STEP: $1 ==="; echo "SKIPPED_${{1}}: $2"; skipped="$skipped $1"; }}
skip_nogit() {{ echo "=== CHECK: $1 ==="; echo "SKIPPED_${{1}}: $2"; nogit="$nogit $1"; }}
skip_advisory() {{ echo "=== ADVISORY: $1 ==="; echo "SKIPPED_${{1}}: $2"; skipped_adv="$skipped_adv $1"; }}
manual_step() {{ echo "=== MANUAL: $1 ==="; echo "$2"; manual="$manual $1"; }}
"""


def failing_script(message, rc=2):
    """What `--emit-script` prints when it cannot make a plan: a script that fails, so that `| bash` is never green."""
    return (
        "#!/usr/bin/env bash\n"
        "# gate-for could not make a plan; this script fails on purpose (an empty script piped into bash is a green run).\n"
        f"echo {shlex.quote('gate-for: ' + message)} >&2\n"
        f"exit {rc}\n"
    )


# What a step checks only with the git history: the name it is reported under, the steps that hold it, the shell
# test for "it cannot be checked here", and why. `-e .git` comes first, so a repository above a copied tree
# never answers. ui/scripts/i18n.mjs compares with HEAD^1, which a depth-1 clone does not have.
NEEDS_GIT = (
    ("tracked_files", ("gate-map", "site-selftest"), "[ ! -e .git ]", "not a git checkout: the map's checks of the tracked files (every file mapped, every script named) do not run; CI runs them, and `make gate-t0` in a checkout"),
    ("i18n_previous", ("ui-static", "ui-i18n"), '! { [ -e .git ] && git rev-parse -q --verify "HEAD^1" >/dev/null 2>&1; }', "no .git or no previous commit: the i18n check cannot compare the locale files with it; CI's ui job does"),
)


def render_script(plan, with_advisory=False):
    cfg = plan.cfg
    what = f"mode {plan.mode}, {len(plan.files)} changed file(s)"
    out = [_PRELUDE.format(what=what, rustflags=cfg["policy"]["rustflags"])]
    if plan.overrides:
        out.append("# OVERRIDES: " + "; ".join(plan.overrides))
        out.append(f"echo {shlex.quote('OVERRIDES: ' + '; '.join(plan.overrides))}")
    sels = plan.ordered("R") + (plan.ordered("A") if with_advisory else [])
    held = {s.id for s in sels}
    for name, steps, cannot, why in NEEDS_GIT:
        if held & set(steps):  # asked when the script runs: it may be made in a checkout and run in a copy
            out.append(f"if {cannot}; then skip_nogit {name} {shlex.quote(why)}; fi")
    for s in sels:
        d = plan.step_def(s.id)
        name = re.sub(r"[^A-Za-z0-9_]", "_", s.id)
        cmd = plan.command(s)
        if d.get("manual"):
            out.append(f"manual_step {name} {shlex.quote(cmd.lstrip('# ').strip())}")
            continue
        run = f"run_step {name} bash -c {shlex.quote(cmd)}"
        needs = [n for n in d.get("needs", [])]
        if needs:
            cond = " && ".join(f"command -v {shlex.quote(n)} >/dev/null 2>&1" for n in needs)
            skip = "skip_step" if s.level == "R" else "skip_advisory"
            out.append(f"if {cond}; then {run}; else {skip} {name} {shlex.quote('needs ' + ', '.join(needs))}; fi")
        else:
            out.append(run)
    if not with_advisory:
        for s in plan.ordered("A"):
            out.append(f"# advisory, not run: {s.id}: {plan.command(s)}")
    out.append('echo "SKIPPED_STEPS:${skipped:- none}"')
    out.append('echo "SKIPPED_ADVISORY:${skipped_adv:- none}"')
    out.append('echo "SKIPPED_NO_GIT:${nogit:- none}"')
    out.append('echo "MANUAL_STEPS:${manual:- none}"')
    out.append('note=""')
    # (what was left out, its list, the variable that accepts it, what the accepted line says, what to do)
    gaps = [
        ('[ -n "$skipped" ]', "GATE_ALLOW_SKIP", "ACCEPTED SKIP:$skipped",
         "A skipped required step is not a pass: run it where its program exists"),
        ('[ -n "$nogit" ]', "GATE_ALLOW_NO_GIT", "ACCEPTED NO GIT:$nogit",
         "Without the git history some checks did not run: run the script in a checkout that has it"),
    ]
    if plan.narrowing_override:
        gaps.append(("true", "GATE_FOR_ACCEPT_OVERRIDE", "ACCEPTED NARROWING OVERRIDE: not a gate",
                     "This plan was made with a narrowing override (see OVERRIDES): it is not a gate"))
    for test, var, accepted, what in gaps:
        fail = '[ "$overall" -eq 0 ] && overall=3; '
        if plan.release:  # no variable is read: a runner that always sets one must not turn a release green
            out.append(f'if {test}; then echo "{what}. A release gate accepts no skip ({var} has no effect here)"; {fail}fi')
        else:
            out.append(
                f'if {test}; then if [ "${{{var}:-0}}" != 1 ]; then '
                f'echo "{what} (or accept that with {var}=1 and say so in the report)"; {fail}'
                f'else note="$note ({accepted}; not a release gate)"; fi; fi'
            )
    if plan.release:
        out.append('note=" (release gate)"')
    out.append('echo "GATE_FOR_OVERALL=$overall$note"')
    out.append("exit $overall")
    return "\n".join(out) + "\n"


def fast_steps(cfg, tier=None):
    """(id, needs, command) of the steps `make gate-fast` runs, in order, prerequisites first."""
    steps = cfg["step"]
    chosen = sorted((sid for sid, d in steps.items() if "fast" in d), key=lambda s: steps[s]["fast"])
    out, seen = [], set()

    def visit(sid):
        if sid in seen:
            return
        for req in steps[sid].get("requires", []):
            visit(req)
        seen.add(sid)
        out.append(sid)

    for sid in chosen:
        if tier is None or steps[sid]["tier"] == tier:
            visit(sid)
    return [(sid, steps[sid].get("needs", []), steps[sid]["cmd"]) for sid in out]


# --- paths from the command line -----------------------------------------------------------------


def normalise_paths(files):
    """The `--files` paths as git would print them: no `./`, no `//`, no `a/../b`. A path that is absolute,
    empty, uses a backslash or climbs out of the repository is refused (ValueError): a plan for a path
    that was never matched is a plan for nothing."""
    out = []
    for f in files:
        if not f or "\\" in f or f.startswith("/") or re.match(r"^[A-Za-z]:", f):
            raise ValueError(f"{f!r} is not a path relative to the repository root, as git prints them")
        n = posixpath.normpath(f)
        if n == ".." or n.startswith("../") or n == ".":
            raise ValueError(f"{f!r} leaves the repository")
        out.append(n)
    return out


# --- the shadow run, retrospectively (ADR-314) -----------------------------------------------------------


def miss_rate_bound(n, confidence=0.95):
    """With 0 misses in n independent branches, the per-branch miss rate is below this at `confidence`
    (1 - (1 - confidence) ** (1 / n)): 10 branches bound it only to about 26%."""
    return 1.0 - (1.0 - confidence) ** (1.0 / n)


def _failure_covered(plan, failure, cfg):
    """(covered?, detail) for one failure token of a record: step:<id>, clippy:<crate>, test:<crate>, job:<ci job>."""
    kind, _, name = failure.partition(":")
    ids = set(plan.narrow_ids)
    if kind == "step":
        ok = name in ids or (name in ("clippy-ws", "test-ws") and plan.whole_workspace)
        return ok, f"step {name} is " + ("in" if ok else "not in") + " the narrow plan"
    if kind == "clippy":
        ok = name in plan.clippy_set
        return ok, f"clippy of {name} is " + ("in" if ok else "not in") + " the narrow plan's crates"
    if kind == "test":
        ok = name in plan.test_set
        return ok, f"tests of {name} are " + ("in" if ok else "not in") + " the narrow plan's crates"
    if kind == "job":
        job = re.sub(r"\s*\(.*\)$", "", name).strip()  # `test (ubuntu-24.04-arm)` is the job `test`
        jobs = cfg.get("ci_job", {})
        if job not in jobs:
            return None, f"CI job {job!r} is not in the map's [ci_job] table: add it"
        # STRICT: a red job says nothing about which crate or spec failed, so it is covered only when the narrow
        # plan holds EVERY step of the job (a whole-workspace step counts only in a whole-workspace plan). For a
        # job like test, ui, native or migration that means a narrow plan never covers it: record a
        # step:, clippy: or test: token instead. A job with no step is CI-only: always a miss.
        steps = list(jobs[job])
        if not steps:
            return False, f"CI job {job} has no step a round can run (CI-only)"
        if "ci-only" in steps:  # the marker in [ci_job]: the job also runs scripts that are in no step
            return False, f"CI job {job} also runs scripts no step has, so a job: token is never covered (use a step:, clippy: or test: token for precision)"
        absent = [s for s in steps if not (s in ids or (s in ("clippy-ws", "test-ws") and plan.whole_workspace))]
        return not absent, (f"the narrow plan holds every step of CI job {job}" if not absent else f"CI job {job} is covered only by all of its steps; the narrow plan lacks {', '.join(absent)} (use a step:, clippy: or test: token for precision)")
    return None, f"unknown failure token {failure!r} (use step:, clippy:, test: or job:)"


def replay(records, root, cfg, graph, rules=None):
    """The retrospective half of the shadow run: for each record (a commit and the checks that failed on it),
    was every failure inside the NARROW plan of that commit's diff? With a `base` in the record the diff is
    `base...sha`, the whole push or branch; without one, the commit alone. Only narrow-mode commits make a claim;
    a commit whose plan is the full gate is listed and not counted. Flake and infra labels count only with
    the owner's signature (`"signed_by": "owner"`). Reads the local repository only: no network."""
    rows = []
    for rec in records:
        sha = rec.get("sha", "")
        row = {"sha": sha[:10], "kind": rec.get("kind", "real"), "signed_by": rec.get("signed_by"), "source": rec.get("source", "ci")}
        try:
            if not sha:  # `base...` with nothing after it would quietly mean HEAD
                raise GitError("the record names no commit (sha)")
            if rec.get("base"):  # the whole push or branch, not only its last commit
                out = _git(root, "diff", "--name-only", "--no-renames", f"{rec['base']}...{sha}")
            else:
                out = _git(root, "show", "-m", "--first-parent", "--no-renames", "--name-only", "--format=", sha)
        except GitError as e:
            for failure in rec.get("failed", []) or [""]:
                rows.append({**row, "failure": failure, "verdict": "error", "detail": f"cannot read the commit: {e}", "mode": None})
            continue
        files = [x for x in out.splitlines() if x]
        if not files:
            rows.append({**row, "failure": ",".join(rec.get("failed", [])), "verdict": "error", "detail": "the commit changes no file: nothing to plan", "mode": None})
            continue
        plan = make_plan(files, cfg, graph, rules)
        for failure in rec.get("failed", []):
            r = {**row, "failure": failure, "mode": plan.mode}
            if plan.mode == "full":
                r.update(verdict="full-mode", detail="the plan is the full gate (" + ", ".join(sorted({e["rule"] for e in plan.escalations})) + "): not a narrow claim")
            elif row["kind"] in ("flake", "infra") and row["signed_by"] == "owner":
                r.update(verdict="excluded", detail=f"{row['kind']}, signed by the owner")
            else:
                ok, detail = _failure_covered(plan, failure, cfg)
                if ok is None:
                    r.update(verdict="error", detail=detail)
                else:
                    if row["kind"] in ("flake", "infra"):
                        detail += f" ({row['kind']} label without the owner's signature counts as real)"
                    r.update(verdict="covered" if ok else "miss", detail=detail)
            rows.append(r)
    count = lambda v: sum(1 for r in rows if r["verdict"] == v)  # noqa: E731
    return {
        "rows": rows,
        "covered": count("covered"),
        "misses": count("miss"),
        "narrow": count("covered") + count("miss"),
        "full_mode": count("full-mode"),
        "excluded": count("excluded"),
        "errors": count("error"),
    }


def render_replay(res):
    lines = ["gate-for --replay: was each failure inside the narrow plan of its commit?", ""]
    for r in res["rows"]:
        lines.append(f"  {r['sha']:<10}  {r['verdict']:<9}  {r['failure']}  ({r['detail']})")
    lines.append("")
    lines.append(
        f"{len(res['rows'])} failure(s): {res['narrow']} in narrow-mode commits ({res['covered']} covered, {res['misses']} miss), "
        f"{res['full_mode']} in full-mode commits (not counted), {res['excluded']} owner-signed flake or infra (not counted), {res['errors']} error(s)"
    )
    if res["narrow"] and not res["misses"] and not res["errors"]:
        lines.append(f"No miss in {res['narrow']} narrow-mode failure(s): the miss rate is below {miss_rate_bound(res['narrow']) * 100:.1f}% at 95% confidence (1 - 0.05^(1/n)).")
    elif res["misses"]:
        lines.append("There are misses: each becomes a rule, a reader or an escalation in tools/gate/map.toml, and the count starts again (ADR-314).")
    lines.append("job: tokens are STRICT: a red CI job is covered only if the narrow plan holds every step of that job (map [ci_job]) and the job runs nothing else; test, ui, helm, native, migration and oidc are therefore misses for a narrow plan (the cluster's e2e needs all of its steps; oidc is CI-only) unless the record names the step or crate (step:, clippy:, test:).")
    lines.append("This is a floor, not proof: a bound over a few records is wide, the failures of a past run are the ones that happened to occur, and a post-push CI failure counts as a miss.")
    return "\n".join(lines) + "\n"


def read_records(text):
    """JSON lines (blank lines and lines starting with # are skipped), or one JSON array."""
    text = text.strip()
    if text.startswith("["):
        return json.loads(text)
    return [json.loads(ln) for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]


# --- command line ---------------------------------------------------------------------------------


class _Args(argparse.ArgumentParser):
    def error(self, message):
        raise _UsageError(message)


class _UsageError(Exception):
    pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    want_script = "--emit-script" in argv

    def fail(msg, rc=2):
        print(f"gate-for: {msg}", file=sys.stderr)
        if want_script:  # an empty script piped into bash is a green run: print one that fails
            sys.stdout.write(failing_script(msg, rc))
        return rc

    try:
        return _main(argv, fail)
    except _UsageError as e:
        return fail(f"usage: {e}")
    except SystemExit as e:  # --help
        return int(e.code or 0)
    except Exception as e:  # noqa: BLE001 — any doubt is an error, never a quiet plan
        return fail(f"internal error: {type(e).__name__}: {e}")


def _main(argv, fail):
    ap = _Args(description="Which checks a change needs (tools/gate/map.toml).")
    ap.add_argument("--base")
    ap.add_argument("--committed", action="store_true")
    ap.add_argument("--files", nargs="+")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--emit-script", action="store_true")
    ap.add_argument("--with-advisory", action="store_true")
    ap.add_argument("--full", action="store_true")
    ap.add_argument("--release", action="store_true", help="the full gate before a release: every step, and no variable accepts a skip")
    ap.add_argument("--security", action="store_true")
    ap.add_argument("--hot-path", choices=["src", "any", "off"])
    ap.add_argument("--allow-empty", action="store_true", help="plan for a diff with no changed file (otherwise an error: is the base right?)")
    ap.add_argument("--list-fast", action="store_true")
    ap.add_argument("--tier")
    ap.add_argument("--get")
    ap.add_argument("--explain", action="store_true", help="the default output, accepted for symmetry")
    ap.add_argument("--map", default=MAP)
    ap.add_argument("--replay", metavar="FILE", help="records of failures (JSON lines; - is stdin): was each inside the narrow plan of its commit?")
    ap.add_argument("--replay-root", default=ROOT, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    cfg = load_map(args.map)
    if args.get:
        print(cfg["policy"][args.get])
        return 0
    if args.list_fast:
        for sid, needs, cmd in fast_steps(cfg, args.tier):
            print(f"{sid}\t{','.join(needs) or '-'}\t{cmd}")  # "-": an empty field would not survive `read`
        return 0
    graph = Graph.from_repo()
    if args.replay:
        try:
            text = sys.stdin.read() if args.replay == "-" else open(args.replay, encoding="utf-8").read()
            res = replay(read_records(text), args.replay_root, cfg, graph)
        except (OSError, ValueError) as e:
            return fail(f"cannot read the records: {e}")
        sys.stdout.write(render_replay(res))
        return 1 if res["misses"] or res["errors"] else 0
    info = {}
    base = args.base or cfg["policy"]["base"]
    # Only the full gate can be planned with no list of changes; it then holds everything (ADR-316).
    unknown = None
    try:
        if args.release:
            if args.files or args.base or args.committed:
                return fail("--release plans every step whatever changed: it takes no --files, --base or --committed")
            args.full = True
            files, unknown = [], "--release: every step, whatever changed, and no skip can be accepted"
        elif args.files:
            files = normalise_paths(args.files)
        elif args.full and not is_checkout(ROOT):
            if args.base or args.committed:
                return fail("--base and --committed ask git, and this tree has no .git")
            files, unknown = [], "no .git: the changed files are unknown"
        else:
            files, info = changed_files(base, ROOT, args.committed)
    except (GitError, ValueError) as e:
        return fail(str(e))
    if not files and unknown is None:
        where = f"{info['base']} at {info['base_sha']} (HEAD at {info['head_sha']})" if info else base
        if args.full:  # before a release, and after a push, there is no diff: that is no reason to check less
            unknown = f"no file changed against {where}"
        elif not args.allow_empty:
            return fail(
                f"no changes against {where}: is the base right (git fetch origin)? A plan for nothing is not a pass; "
                "--full runs the whole gate whatever changed; --allow-empty prints the cheap checks anyway",
                3,
            )
    plan = make_plan(files, cfg, graph, hot_path=args.hot_path, security=args.security, force_full=args.full, files_unknown=unknown is not None)
    plan.info = info
    plan.release = args.release
    if unknown is not None:
        plan.overrides.append(f"{unknown}, so the plan holds every step a change could require")
    if args.files:
        plan.overrides.append("--files: the paths were given, not read from git")
    if args.hot_path and args.hot_path != cfg["policy"]["hot_path_escalates"]:
        plan.overrides.append(f"--hot-path {args.hot_path} (the map says {cfg['policy']['hot_path_escalates']})")
        plan.narrowing_override = plan.narrowing_override or args.hot_path == "off"
    if os.path.abspath(args.map) != os.path.abspath(MAP):
        plan.overrides.append(f"--map {args.map} (not tools/gate/map.toml)")
        plan.narrowing_override = True
    if args.base and args.base != cfg["policy"]["base"]:
        plan.overrides.append(f"--base {args.base} (the map says {cfg['policy']['base']})")
    if args.committed:
        plan.overrides.append("--committed: uncommitted and untracked files are ignored")
    if args.full:
        plan.overrides.append("--full: the full gate was asked for")
    if args.security:
        plan.overrides.append("--security: one level up from the area's tiers")
    if args.allow_empty and not files:
        plan.overrides.append("--allow-empty: the diff has no changed file")
    if args.json:
        print(json.dumps(to_json(plan), indent=2))
    elif args.emit_script:
        sys.stdout.write(render_script(plan, args.with_advisory))
    else:
        sys.stdout.write(render_text(plan))
    return 0


if __name__ == "__main__":
    sys.dont_write_bytecode = True
    sys.exit(main())
