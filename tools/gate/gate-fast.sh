#!/usr/bin/env bash
# REQ: DOC-006 (ADR-313, Proposed) — the cheap checks first, so a mistake costs seconds and not a gate.
#
#   make gate-t0     the checks that need no compile: formatting, the lock file, this map's tests, the generated
#                    files (Grafana, Unraid, the bump script, the docs index, the site, the requirement trace)
#   make gate-fast   gate-t0, then the web UI's i18n check, the source-scan guard tests (they compile the
#                    binary crate's tests) and clippy for the whole workspace with CI's flags, last
#
# The steps, their order and their commands are the `fast` steps of tools/gate/map.toml (one place); the
# Makefile's own targets do the Rust ones. Each step prints its time. The first failure stops the run
# (GATE_KEEP_GOING=1 runs the rest); a step whose program is missing here is SKIPPED, listed, and says so
# in the last line. GATE_DRY_RUN=1 prints what would run. This is not the full gate: see `make gate-full-script`.
set -u
cd "$(dirname "$0")/../.." || exit 2
mode="${1:-fast}"
case "$mode" in
  t0) tier_args=(--tier T0) ;;
  fast) tier_args=() ;;
  *) echo "usage: $0 [t0|fast]" >&2; exit 2 ;;
esac
export RUSTFLAGS="${RUSTFLAGS:-$(python3 -I tools/gate/gate_for.py --get rustflags)}"
overall=0
skipped=""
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
done < <(python3 -I tools/gate/gate_for.py --list-fast ${tier_args[@]+"${tier_args[@]}"})
echo "gate-$mode: $ran step(s) run in $((SECONDS - total_start)) s; skipped:${skipped:- none}; overall=$overall"
[ -n "$skipped" ] && echo "A skipped step did not pass: run it where its program exists (the VM) before you call the change checked."
exit $overall
