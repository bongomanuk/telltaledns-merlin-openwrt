#!/usr/bin/env bash
# REQ: CLU-008 (T6.11) — the chart's alert rules, evaluated by Prometheus's own `promtool test
# rules` against synthetic series (deploy/helm/tests/alerts.test.yml): a disk under 10% free,
# memory pressure, an OOM kill, CPU throttling, and heat fire; healthy values don't.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
# rules <file> [helm args...] — the chart's alert rules as a Prometheus rules file.
rules() {
  local to=$1
  shift
  helm template telltale "$here/telltale" --set prometheusRule.enabled=true "$@" \
    --show-only templates/monitoring.yaml > "$out/rendered.yaml"
  # The PrometheusRule's `spec` is a plain Prometheus rules file, indented by two.
  python3 - "$out/rendered.yaml" "$to" <<'PY'
import sys
docs = open(sys.argv[1]).read().split("\n---")
doc = next(d for d in docs if "kind: PrometheusRule" in d)
lines = doc.split("\n")
start = next(i for i, l in enumerate(lines) if l.strip() == "spec:")
body = [l[2:] if l.startswith("  ") else l for l in lines[start + 1:]]
open(sys.argv[2], "w").write("\n".join(body) + "\n")
PY
}
rules "$out/rules.yml"
# REQ: OBS-005 (GitHub issue #273) — prometheusRule.certExpiryDays and clusterCertExpiryDays:
# a configured value (each on its own, so it moves only its own alert), the singular, a release
# upgraded with --reuse-values (no value: 14, never 0), and what the schema refuses.
rules "$out/rules-cert-days.yml" --set prometheusRule.certExpiryDays=2
rules "$out/rules-cluster-cert-days.yml" --set prometheusRule.clusterCertExpiryDays=7
has() { grep -qF -- "$2" "$1" || { echo "alerts-test: $3" >&2; exit 1; }; }
rules "$out/one.yml" --set prometheusRule.certExpiryDays=1 --set prometheusRule.clusterCertExpiryDays=1
has "$out/one.yml" 'expires in under 1 day.' "clusterCertExpiryDays=1 should read 'under 1 day'"
has "$out/one.yml" 'expires in under 1 day;' "certExpiryDays=1 should read 'under 1 day'"
rules "$out/unset.yml" --set prometheusRule.certExpiryDays=null --set prometheusRule.clusterCertExpiryDays=null
cmp -s "$out/rules.yml" "$out/unset.yml" || { echo "alerts-test: without the certificate values the rules differ from the default" >&2; exit 1; }
for key in certExpiryDays clusterCertExpiryDays; do
  for bad in 0 366 1.5 soon; do
    if helm template telltale "$here/telltale" --set prometheusRule.$key=$bad > /dev/null 2>&1; then
      echo "alerts-test: the schema accepted $key=$bad" >&2
      exit 1
    fi
  done
done
cp "$here"/tests/alerts*.test.yml "$out/"
chmod -R a+rX "$out"   # promtool runs as nobody in its image
[ "${SHOW:-}" = 1 ] && cat "$out/rules.yml"
# A promtool on PATH (3.x) if there is one, else Prometheus's image.
if command -v promtool >/dev/null; then
  (cd "$out" && promtool test rules alerts.test.yml alerts-cert-days.test.yml alerts-cluster-cert-days.test.yml)
else
  docker run --rm -v "$out:/w" -w /w --entrypoint promtool prom/prometheus:v3.5.0 test rules alerts.test.yml alerts-cert-days.test.yml alerts-cluster-cert-days.test.yml
fi
