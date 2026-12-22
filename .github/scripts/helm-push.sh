#!/usr/bin/env bash
# REQ: OPS-002 — pushes a packaged chart, and pushes it again if the registry has not yet served
# the manifest it has just stored. Helm 4 uploads the manifest, reads it back by digest, then tags
# it; ghcr.io can answer that read with 404, and Helm does not try again:
#   Error: failed to perform "Tag" on destination: sha256:...: not found
# The same .tgz gives the same manifest digest (Helm dates the manifest from the file), so a repeat
# only has to add the tag: package once, never between attempts. Every other failure fails at once,
# with helm's own exit status. At most 6 pushes and 155 s of waiting.
#
#   bash .github/scripts/helm-push.sh <chart.tgz> <oci://registry/path> [helm push flags]
set -euo pipefail

log=$(mktemp)
trap 'rm -f "$log"' EXIT
waits=(5 10 20 40 80)
tries=$((${#waits[@]} + 1))

for ((n = 1; ; n++)); do
  echo "helm push: attempt $n of $tries"
  rc=0
  helm push "$@" 2>&1 | tee "$log" || rc=$?
  [ "$rc" -ne 0 ] || exit 0
  grep -Eq 'failed to perform "Tag" on destination: sha256:[0-9a-f]{64}: not found' "$log" || exit "$rc"
  [ "$n" -lt "$tries" ] || break
  wait=${waits[n - 1]}
  echo "::warning title=chart push::the registry has not served the manifest yet; pushing the same file again in ${wait}s"
  sleep "$wait"
done

echo "::error title=chart push::the registry still did not serve the manifest after $tries attempts"
exit "$rc"
