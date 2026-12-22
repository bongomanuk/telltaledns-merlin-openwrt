#!/usr/bin/env bash
# REQ: DOC-006 (ADR-314) — the cheap checks first, so a mistake costs seconds and not a gate.
#
#   make gate-t0     the checks that need no compile: formatting, the lock file, this map's tests, the generated
#                    files (Grafana, Unraid, the bump script, the docs index, the site, the requirement trace)
#   make gate-fast   gate-t0, then clippy for the whole workspace with CI's flags (first after tier 0: a lint
#                    costs a minute here and fifteen after the tests), the web UI's i18n check, and the
#                    source-scan guard tests (they compile the binary crate's tests)
#
# `make gate-t0` does not compile. `make gate-fast` COMPILES (clippy and test binaries for the whole workspace):
# run it on a build machine, one heavy job at a time, not on a laptop.
#
# The steps, their order and their commands are the `fast` steps of tools/gate/map.toml (one place); the
# Makefile's own targets do the Rust ones. Each step prints its time. The first failure stops the run
# (GATE_KEEP_GOING=1 runs the rest). It fails SAFE: no usable python3 (3.11 or newer), no steps listed, or a
# step skipped because its program is not installed here, is a non-zero exit (a skip can be accepted for one
# run with GATE_ALLOW_SKIP=1, and is still printed). GATE_DRY_RUN=1 prints what would run. In a source tree
# without .git some checks inside a step do not run: that is a non-zero exit too, unless GATE_ALLOW_NO_GIT=1.
# This is not the full gate: a round of work runs what `make gate-for` requires; the full gate
# (`make gate-full-script`) runs on the integration tree before anything is pushed to main, and before a
# release (ADR-315).
set -u
here="${BASH_SOURCE[0]}"
case "$here" in */*) here="${here%/*}" ;; *) here=. ;; esac
cd "$here/../.." || exit 2
mode="${1:-fast}"
case "$mode" in
  t0) tier_args=(--tier T0) ;;
  fast) tier_args=() ;;
  *) echo "usage: $0 [t0|fast]" >&2; exit 2 ;;
esac
if ! command -v python3 >/dev/null 2>&1; then
  echo "gate-$mode: python3 not found (it must be 3.11 or newer): nothing was checked" >&2
  exit 2
fi
if ! python3 -I -c 'import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)'; then
  echo "gate-$mode: python3 is older than 3.11 (tools/gate/gate_for.py needs tomllib): nothing was checked" >&2
  exit 2
fi
flags=$(python3 -I tools/gate/gate_for.py --get rustflags) || { echo "gate-$mode: cannot read the policy of tools/gate/map.toml: nothing was checked" >&2; exit 2; }
steps=$(python3 -I tools/gate/gate_for.py --list-fast ${tier_args[@]+"${tier_args[@]}"}) || { echo "gate-$mode: cannot list the steps of tools/gate/map.toml: nothing was checked" >&2; exit 2; }
if [ -z "$steps" ]; then
  echo "gate-$mode: the map lists no steps: nothing was checked" >&2
  exit 2
fi
export RUSTFLAGS="${RUSTFLAGS:-$flags}"
overall=0
skipped=""
nogit=""
ran=0
total_start=$SECONDS
while IFS=$'\t' read -r id needs cmd; do
  [ -n "$id" ] || continue
  missing=""
  IFS=',' read -r -a progs <<< "$needs"
  for p in "${progs[@]}"; do
    [ -n "$p" ] && [ "$p" != "-" ] && ! command -v "$p" >/dev/null 2>&1 && missing="$missing $p"
  done
  if [ -n "$missing" ]; then
    echo "--- SKIP  $id (not installed:$missing)"
    skipped="$skipped $id"
    continue
  fi
  if [ "${GATE_DRY_RUN:-0}" = 1 ]; then
    echo "--- WOULD RUN  $id: $cmd"
    continue
  fi
  partial="" # what the step checks only with the git history (the same names and tests as gate_for.py's script)
  case "$id" in
    gate-map | site-selftest) [ -e .git ] || partial=tracked_files ;;
    ui-i18n) { [ -e .git ] && git rev-parse -q --verify "HEAD^1" >/dev/null 2>&1; } || partial=i18n_previous ;;
  esac
  if [ -n "$partial" ] && [[ " $nogit " != *" $partial "* ]]; then
    echo "--- SKIP  $partial (no git history here: part of $id does not run)"
    nogit="$nogit $partial"
  fi
  echo "--- RUN   $id: $cmd"
  t0=$SECONDS
  bash -c "$cmd"
  rc=$?
  ran=$((ran + 1))
  if [ "$rc" -eq 0 ]; then
    echo "--- OK    $id ($((SECONDS - t0)) s)"
  else
    echo "--- FAIL  $id (rc $rc, $((SECONDS - t0)) s)"
    overall=1
    [ "${GATE_KEEP_GOING:-0}" = 1 ] || break
  fi
done <<< "$steps"
note=""
if [ "${GATE_DRY_RUN:-0}" = 1 ]; then
  echo "gate-$mode: DRY RUN: nothing was run, nothing was checked"
  note=" (DRY RUN: nothing was checked)"
else
  if [ -n "$skipped" ]; then
    if [ "${GATE_ALLOW_SKIP:-0}" != 1 ]; then
      echo "A skipped step did not pass: run it where its program exists (a build machine), or accept the skip with GATE_ALLOW_SKIP=1 and say so in the report."
      [ "$overall" -eq 0 ] && overall=3
    else
      note=" (ACCEPTED SKIP:$skipped: those steps did not run)"
    fi
  fi
  if [ -n "$nogit" ]; then
    if [ "${GATE_ALLOW_NO_GIT:-0}" != 1 ]; then
      echo "Without the git history some checks did not run: run this in a checkout that has it, or accept that with GATE_ALLOW_NO_GIT=1 and say so in the report."
      [ "$overall" -eq 0 ] && overall=3
    else
      note="$note (ACCEPTED NO GIT:$nogit: those checks did not run)"
    fi
  fi
  if [ "$ran" -eq 0 ] && [ "$overall" -eq 0 ]; then
    echo "gate-$mode: no step ran: nothing was checked"
    overall=3
  fi
fi
echo "gate-$mode: $ran step(s) run in $((SECONDS - total_start)) s; skipped:${skipped:- none}; overall=$overall$note"
exit $overall
