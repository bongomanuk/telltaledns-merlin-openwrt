#!/usr/bin/env python3
"""REQ: OPS-002 — tests of .github/scripts/helm-push.sh, the image workflow's chart push: the one
registry error it tries again, and that everything else fails at once.

A stub `helm` (and `sleep`, so nothing waits) is put first on PATH: no registry, no network.
Run with the docs checks' tests so CI's `site` job runs them. Standard library only.

Usage: python3 site/build.py --selftest   (or: python3 site/test_helm_push.py)
"""
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, ".github", "scripts", "helm-push.sh")

DIGEST = "sha256:4ec27020a815fc828456ebdaa640cead3c03ad798b3f518684b991144bae6073"
# As the failed run printed it (helm 4.3.3, 2026-12-22).
NOT_SERVED = 'Error: failed to perform "Tag" on destination: {}: not found'.format(DIGEST)
PUSHED = "Pushed: ghcr.io/owner/charts/telltale:1.2.3"
FORBIDDEN = ('Error: failed to perform "Push" on destination: HEAD "https://ghcr.io/v2/owner/charts/'
             'telltale/manifests/{}": response status code 403: Forbidden'.format(DIGEST))
OTHERS = [
    FORBIDDEN,
    'Error: failed to perform "Push" on destination: {}: not found'.format(DIGEST),
    'Error: failed to perform "Tag" on destination: PUT "https://ghcr.io/v2/owner/charts/telltale/'
    'manifests/1.2.3": response status code 403: denied',
    'Error: failed to perform "Tag" on source: {}: not found'.format(DIGEST),
    "Error: out/telltale-1.2.3.tgz: not found",
]
ARGS = ["out/telltale-1.2.3.tgz", "oci://ghcr.io/owner/charts"]

# The stub helm prints line N of `outputs` on its Nth call (the last line from then on); it exits 0
# for a "Pushed:" line and 3 for any other, on stderr like helm.
HELM = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB/calls"
n=$(($(wc -l < "$STUB/calls")))
total=$(($(wc -l < "$STUB/outputs")))
[ "$n" -le "$total" ] || n=$total
line=$(sed -n "${n}p" "$STUB/outputs")
case $line in
  Pushed:*) printf '%s\\n' "$line"; exit 0 ;;
esac
printf '%s\\n' "$line" >&2
exit 3
"""
SLEEP = """#!/bin/sh
printf '%s\\n' "$*" >> "$STUB/sleeps"
"""


@unittest.skipIf(os.name != "posix" or not shutil.which("bash"), "needs bash")
class HelmPush(unittest.TestCase):
    def push(self, *outputs):
        """Runs the script against a helm that answers `outputs` in turn."""
        stub = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, stub, True)
        for name, body in (("helm", HELM), ("sleep", SLEEP)):
            with open(os.path.join(stub, name), "w") as f:
                f.write(body)
            os.chmod(os.path.join(stub, name), 0o755)
        with open(os.path.join(stub, "outputs"), "w") as f:
            f.write("".join(line + "\n" for line in outputs))
        env = dict(os.environ, STUB=stub, PATH=stub + os.pathsep + os.environ["PATH"])
        done = subprocess.run(["bash", SCRIPT] + ARGS, env=env, universal_newlines=True,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)

        def lines(name):
            path = os.path.join(stub, name)
            if not os.path.exists(path):
                return []
            with open(path) as f:
                return f.read().splitlines()

        calls = lines("calls")
        # Always the same file and arguments: a new package would be a new digest.
        self.assertEqual(calls, ["push " + " ".join(ARGS)] * len(calls))
        return done.returncode, len(calls), lines("sleeps"), done.stdout

    def test_ops_002_success_first_try(self):
        code, calls, sleeps, out = self.push(PUSHED)
        self.assertEqual((code, calls, sleeps), (0, 1, []), out)
        self.assertIn(PUSHED, out)
        self.assertNotIn("::warning", out)

    def test_ops_002_tries_again_until_the_manifest_is_served(self):
        for misses, waited in ((1, ["5"]), (2, ["5", "10"]), (5, ["5", "10", "20", "40", "80"])):
            with self.subTest(misses=misses):
                code, calls, sleeps, out = self.push(*[NOT_SERVED] * misses + [PUSHED])
                self.assertEqual((code, calls, sleeps), (0, misses + 1, waited), out)
                self.assertEqual(out.count(NOT_SERVED), misses, out)
                self.assertIn("attempt {} of 6".format(misses + 1), out)
                self.assertIn(PUSHED, out)

    def test_ops_002_gives_up_with_helms_output_and_status(self):
        code, calls, sleeps, out = self.push(NOT_SERVED)
        self.assertEqual((code, calls, sleeps), (3, 6, ["5", "10", "20", "40", "80"]), out)
        self.assertEqual(out.count(NOT_SERVED), 6, out)
        self.assertIn("::error title=chart push::", out)

    def test_ops_002_any_other_error_fails_at_once(self):
        for error in OTHERS:
            with self.subTest(error=error):
                code, calls, sleeps, out = self.push(error, PUSHED)
                self.assertEqual((code, calls, sleeps), (3, 1, []), out)
                self.assertIn(error, out)

    def test_ops_002_another_error_after_a_miss_ends_the_retries(self):
        code, calls, sleeps, out = self.push(NOT_SERVED, FORBIDDEN, PUSHED)
        self.assertEqual((code, calls, sleeps), (3, 2, ["5"]), out)
        self.assertIn(FORBIDDEN, out)


if __name__ == "__main__":
    unittest.main(verbosity=2)
