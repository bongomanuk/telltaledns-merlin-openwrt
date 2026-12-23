#!/usr/bin/env bash
# REQ: DOC-006 (ADR-315) — "the generator changes nothing", without needing git (a build machine's
# source tree has no .git). Copies each FILE aside, runs COMMAND, and fails when a FILE differs from
# the copy. The copy is put back then, so a second run fails too instead of passing on the file the
# first one rewrote. A missing FILE, a failed COMMAND or a missing `cmp` is a failure.
#
# usage: unchanged.sh FILE... -- COMMAND [ARG...]
set -u
files=()
while [ $# -gt 0 ] && [ "$1" != -- ]; do
  files+=("$1")
  shift
done
if [ ${#files[@]} -eq 0 ] || [ $# -lt 2 ]; then
  echo "usage: $0 FILE... -- COMMAND [ARG...]" >&2
  exit 2
fi
shift
keep=$(mktemp -d) || exit 2
trap 'rm -rf "$keep"' EXIT
for i in "${!files[@]}"; do
  if [ ! -f "${files[$i]}" ]; then
    echo "unchanged: ${files[$i]} is missing: a generated file is committed" >&2
    exit 1
  fi
  cp -p "${files[$i]}" "$keep/$i" || exit 2
done
"$@"
rc=$?
differs=0
for i in "${!files[@]}"; do
  if ! cmp -s "$keep/$i" "${files[$i]}"; then
    echo "unchanged: ${files[$i]} is not what the generator writes: regenerate it and commit it" >&2
    diff -u "$keep/$i" "${files[$i]}" | head -n 40 >&2
    cp -p "$keep/$i" "${files[$i]}" || echo "unchanged: could not put ${files[$i]} back" >&2
    differs=1
  fi
done
[ "$rc" -eq 0 ] || exit "$rc"
exit "$differs"
