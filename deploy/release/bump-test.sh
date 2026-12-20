#!/usr/bin/env bash
# REQ: OPS-004 (T9.26, ADR-097), DOC-006 — deploy/release/bump.sh moves the version everywhere it is
# written and, once the version it leaves was released, points the project site's release badge
# (site/index.html) at that release.
# No network and no cargo: bump.sh runs in a temp copy of the files it edits, with a fake `cargo`.
#   1. notes file for the old version present -> the badge's tag link and visible text say the old
#      version, nothing else on that line or in the file changes, the other bump steps still ran.
#   2. no notes file (a version that was never released) -> the badge is left alone, one-line note, exit 0.
#   3. the badge line missing -> a loud failure that names the file.
#   4. the badge already at the release -> accepted, unchanged.
#   5. the real site/index.html of this checkout is accepted by the pattern.
# Usage: deploy/release/bump-test.sh
set -euo pipefail
cd "$(dirname "$0")/../.."
REPO=$PWD
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
fail() { echo "FAIL: $*"; [ -z "${GITHUB_ACTIONS:-}" ] || echo "::error title=bump-test::FAIL: $*"; exit 1; }
n=0
ok() { n=$((n + 1)); echo "ok $1"; }

# A fake cargo: bump.sh only asks it to refresh Cargo.lock.
mkdir "$T/fakebin"
printf '#!/bin/sh\nexit 0\n' > "$T/fakebin/cargo"
chmod +x "$T/fakebin/cargo"

# tree DIR OLD [badge-line-file]: the files bump.sh edits, at version OLD.
tree() {
  local d=$1 old=$2 index=${3:-}
  mkdir -p "$d/deploy/release/notes" "$d/crates/telltale-core" "$d/deploy/helm/telltale" "$d/docs/api" "$d/site"
  cp "$REPO/deploy/release/bump.sh" "$d/deploy/release/bump.sh"
  printf '[workspace]\nmembers = ["crates/*"]\n\n[workspace.package]\nversion = "%s"\n' "$old" > "$d/Cargo.toml"
  printf '[package]\nname = "telltale-core"\nversion.workspace = true\n\n[dependencies]\ntelltale-util = { version = "%s", path = "../telltale-util" }\n' "$old" > "$d/crates/telltale-core/Cargo.toml"
  printf 'name: telltale\nversion: %s\n' "$old" > "$d/deploy/helm/telltale/Chart.yaml"
  printf '{\n  "info": {\n    "version": "%s"\n  }\n}\n' "$old" > "$d/docs/api/openapi.json"
  if [ -n "$index" ]; then cp "$index" "$d/site/index.html"; else
    printf '<p>top</p>\n    <a class="badge" href="https://github.com/o/r/releases/tag/v0.1.0"><span class="dot"></span> v0.1.0 — blocking, the web UI, and clustering all work today</a>\n    <a href="https://github.com/o/r/releases/tag/v0.1.0">other link</a>\n<p>bottom</p>\n' > "$d/site/index.html"
  fi
}
bump() { local d=$1 new=$2; PATH="$T/fakebin:$PATH" sh "$d/deploy/release/bump.sh" "$new"; }

# 1. released: the notes file exists
d=$T/released; tree "$d" 0.5.0; echo "notes" > "$d/deploy/release/notes/v0.5.0.md"
cp "$d/site/index.html" "$T/released.before"
out=$(bump "$d" 0.6.0 2>&1) || fail "bump with notes failed: $out"
grep -q '^version = "0.6.0"' "$d/Cargo.toml" || fail "workspace version not bumped"
grep -q 'telltale-util = { version = "0.6.0", path' "$d/crates/telltale-core/Cargo.toml" || fail "crate requirement not bumped"
grep -q '^version: 0.6.0' "$d/deploy/helm/telltale/Chart.yaml" || fail "chart version not bumped"
want='    <a class="badge" href="https://github.com/o/r/releases/tag/v0.5.0"><span class="dot"></span> v0.5.0 — blocking, the web UI, and clustering all work today</a>'
grep -qxF "$want" "$d/site/index.html" || fail "badge not at v0.5.0: $(grep badge "$d/site/index.html")"
[ "$(diff "$T/released.before" "$d/site/index.html" | grep -c '^>')" = 1 ] || fail "more than the badge line changed"
grep -qxF '    <a href="https://github.com/o/r/releases/tag/v0.1.0">other link</a>' "$d/site/index.html" || fail "a non-badge release link changed"
ok "bump with the old version's notes file points the badge at the old version, nothing else changes"

# 2. never released: no notes file
d=$T/unreleased; tree "$d" 0.5.0
cp "$d/site/index.html" "$T/unreleased.before"
out=$(bump "$d" 0.6.0 2>&1) || fail "bump without notes failed: $out"
cmp -s "$T/unreleased.before" "$d/site/index.html" || fail "badge changed although v0.5.0 has no notes file"
echo "$out" | grep -q 'site badge is left as it is' || fail "no note printed: $out"
grep -q '^version = "0.6.0"' "$d/Cargo.toml" || fail "workspace version not bumped without notes"
ok "no notes file: the badge is untouched, a note says so, the bump itself still runs"

# 3. badge line missing
d=$T/missing; tree "$d" 0.5.0; echo "notes" > "$d/deploy/release/notes/v0.5.0.md"
printf '<p>no badge here</p>\n' > "$d/site/index.html"
if out=$(bump "$d" 0.6.0 2>&1); then fail "bump succeeded without a badge line"; fi
echo "$out" | grep -q "site/index.html's release badge not found or not updated to v0.5.0" || fail "wrong error: $out"
ok "missing badge line is a loud failure"

# 4. already at the release
d=$T/same; tree "$d" 0.5.0; echo "notes" > "$d/deploy/release/notes/v0.5.0.md"
sed -i 's/v0\.1\.0/v0.5.0/g' "$d/site/index.html"
cp "$d/site/index.html" "$T/same.before"
bump "$d" 0.6.0 >/dev/null 2>&1 || fail "bump with an up-to-date badge failed"
cmp -s "$T/same.before" "$d/site/index.html" || fail "an up-to-date badge changed"
ok "a badge already at the release stays as it is"

# 5. the checkout's own page
d=$T/real; tree "$d" 0.5.0 "$REPO/site/index.html"; echo "notes" > "$d/deploy/release/notes/v0.5.0.md"
bump "$d" 0.6.0 >/dev/null 2>&1 || fail "the real site/index.html was not accepted"
grep -q 'class="badge" href="https://github.com/[^"]*/releases/tag/v0.5.0"><span class="dot"></span> v0.5.0 — ' "$d/site/index.html" || fail "the real badge was not updated"
[ "$(diff "$REPO/site/index.html" "$d/site/index.html" | grep -c '^>')" -le 1 ] || fail "the real page changed on more than one line"
ok "the real site/index.html badge line matches the pattern"

echo "bump-test: $n checks passed"
