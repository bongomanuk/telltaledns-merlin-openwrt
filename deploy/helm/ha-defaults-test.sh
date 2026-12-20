#!/usr/bin/env bash
# REQ: OPS-002, CLU-009 (ADR-295, T62.1). The chart's resolver PodDisruptionBudget and soft spread, and
# the opt-in controller budget, with `helm template` only (deploy/helm/scaled-e2e.sh runs them on kind):
#   - `mode: scaled` with a Deployment of two or more resolver pods gets a budget and a hostname spread;
#   - nothing else changes: every `allInOne` object, and the ConfigMap in every mode, equal the render with
#     both switches off (so these two features add only the budget and the spread). Compared with 0.13.0,
#     a default 2Gi volume also gets the query-log cap of first-hour-test.sh, and that is not tested here;
#   - no HPA, no `lookup`: the budget is a plain boolean, decided from the values alone.
# Needs helm and python3.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
# A Secret of the user's own: the generated join secret is random, so two renders would differ.
scaled=(--set mode=scaled --set cluster.bootstrapSecret.existingSecret=join)
render() { helm template ha "$here/telltale" -n dns --kube-version "${KUBE:-1.31.0}" "$@"; }
same() { # label file file
  if diff -u "$2" "$3" > "$tmp/diff"; then ok "$1"; else bad "$1"; head -40 "$tmp/diff"; fi
}
count() { grep -c "$1" "$2" || true; }
# The YAML document of one object, by its metadata name, out of a rendered stream.
doc() { python3 -I -c 'import sys
n = sys.argv[1]
for d in sys.stdin.read().split("\n---\n"):
    if "\n  name: " + n + "\n" in d:
        print(d)' "$1"; }
# A key line and everything indented under it.
block() { python3 -I -c 'import sys
head = sys.argv[1]
ind = len(head) - len(head.lstrip())
out = []
on = False
for line in sys.stdin.read().splitlines():
    if line == head:
        on = True
        out.append(line)
        continue
    if on:
        if line.strip() and len(line) - len(line.lstrip()) <= ind:
            break
        out.append(line)
while out and not out[-1].strip():
    out.pop()
print("\n".join(out))' "$1"; }
# The budget template of a render. Helm says "could not find template" when the file renders to nothing:
# that is an empty result. Any other helm failure is loud (stderr, and a failing status), so a negative
# check ("no budget") cannot pass because the chart did not render at all.
pdbs() {
  local out rc=0
  out=$(render "$@" --show-only templates/pdb.yaml 2>"$tmp/pdbs.err") || rc=$?
  if [ "$rc" != 0 ]; then
    if grep -q 'could not find template templates/pdb.yaml' "$tmp/pdbs.err"; then return 0; fi
    echo "FAIL: helm template failed for pdb.yaml ($*):" >&2
    cat "$tmp/pdbs.err" >&2
    return 1
  fi
  printf '%s\n' "$out"
}
resolvers() { render "$@" --show-only templates/resolvers.yaml; }
refused() { # label needle <helm arguments...>
  local label=$1 needle=$2 out
  shift 2
  # helm 3 words a schema error with the dotted name (resolvers.podDisruptionBudget.enabled: ...), helm 4
  # with a slash path (at '/resolvers/podDisruptionBudget/enabled': ...): read both as the dotted name.
  if out=$(render "$@" 2>&1); then bad "$label: rendered"
  elif grep -qF -- "$needle" <<<"${out//\//.}"; then ok "$label: refused, naming $needle"
  else bad "$label: refused without naming $needle: $out"; fi
}

# 1. allInOne: no budget, no spread, and the toggles change nothing.
render > "$tmp/aio.yaml"
count '^kind: PodDisruptionBudget$' "$tmp/aio.yaml" | grep -qx 0 && ok "allInOne: no PodDisruptionBudget" || bad "allInOne renders a PodDisruptionBudget"
count 'topologySpreadConstraints' "$tmp/aio.yaml" | grep -qx 0 && ok "allInOne: no topologySpreadConstraints" || bad "allInOne renders a spread"
render --set resolvers.podDisruptionBudget.enabled=false --set resolvers.spread.enabled=false > "$tmp/aio-off.yaml"
same "allInOne: the resolver toggles change nothing, byte for byte" "$tmp/aio.yaml" "$tmp/aio-off.yaml"
render --set resolvers.replicas=5 --set resolvers.kind=DaemonSet > "$tmp/aio-ds.yaml"
same "allInOne: resolvers.* is ignored, byte for byte" "$tmp/aio.yaml" "$tmp/aio-ds.yaml"

# 2. scaled, the defaults: one budget for the resolver pods, a soft spread in their pod template.
pdbs "${scaled[@]}" > "$tmp/pdb.yaml"
[ "$(count '^kind: PodDisruptionBudget$' "$tmp/pdb.yaml")" = 1 ] && ok "scaled: exactly one PodDisruptionBudget" || bad "scaled: $(count '^kind: PodDisruptionBudget$' "$tmp/pdb.yaml") budgets"
grep -q '^apiVersion: policy/v1$' "$tmp/pdb.yaml" && ok "policy/v1" || bad "not policy/v1"
doc ha-telltale-resolver < "$tmp/pdb.yaml" > "$tmp/pdb-resolver.yaml"
grep -q '^  maxUnavailable: 1$' "$tmp/pdb-resolver.yaml" && ! grep -q 'minAvailable' "$tmp/pdb-resolver.yaml" \
  && ok "named like the Deployment, maxUnavailable: 1" || bad "the budget: $(cat "$tmp/pdb-resolver.yaml")"
grep -q '^  unhealthyPodEvictionPolicy: AlwaysAllow$' "$tmp/pdb-resolver.yaml" && ok "unhealthyPodEvictionPolicy: AlwaysAllow on 1.31" || bad "no unhealthyPodEvictionPolicy on 1.31"
resolvers "${scaled[@]}" > "$tmp/deploy.yaml"
block '  selector:' < "$tmp/pdb-resolver.yaml" > "$tmp/pdb-selector.txt"
block '  selector:' < "$tmp/deploy.yaml" > "$tmp/deploy-selector.txt"
same "the budget selects the Deployment's pods (component resolver), never the controller's" "$tmp/deploy-selector.txt" "$tmp/pdb-selector.txt"
grep -q 'app.kubernetes.io/component: resolver' "$tmp/pdb-selector.txt" && ok "the selector names component: resolver" || bad "selector: $(cat "$tmp/pdb-selector.txt")"
block '      topologySpreadConstraints:' < "$tmp/deploy.yaml" > "$tmp/spread.got"
cat > "$tmp/spread.want" <<'EOF'
      topologySpreadConstraints:
        - maxSkew: 1
          topologyKey: kubernetes.io/hostname
          whenUnsatisfiable: ScheduleAnyway
          labelSelector:
            matchLabels:
              app.kubernetes.io/name: telltale
              app.kubernetes.io/instance: ha
              app.kubernetes.io/component: resolver
EOF
same "the Deployment's pod template: a soft hostname spread over the resolver pods" "$tmp/spread.want" "$tmp/spread.got"
[ "$(count 'topologySpreadConstraints' <(render "${scaled[@]}" --show-only templates/statefulset.yaml))" = 0 ] && ok "the controller pod has no spread" || bad "the controller has a spread"

# 3. Kubernetes 1.26 has no unhealthyPodEvictionPolicy (alpha, gate off): it is left out.
KUBE=1.26.0 pdbs "${scaled[@]}" > "$tmp/pdb-126.yaml"
{ grep -q '^kind: PodDisruptionBudget$' "$tmp/pdb-126.yaml" && ! grep -q unhealthyPodEvictionPolicy "$tmp/pdb-126.yaml" && grep -q '^  maxUnavailable: 1$' "$tmp/pdb-126.yaml"; } \
  && ok "1.26: the budget without unhealthyPodEvictionPolicy" || bad "1.26: $(cat "$tmp/pdb-126.yaml")"
KUBE=v1.36.4+k3s1 pdbs "${scaled[@]}" | grep -q '^  unhealthyPodEvictionPolicy: AlwaysAllow$' && ok "a k3s version string (v1.36.4+k3s1) counts as 1.27 or later" || bad "k3s version string"

# 4. Fewer than two resolver pods: no budget (one pod's budget only blocks drains).
for n in 1 0; do
  pdbs "${scaled[@]}" --set "resolvers.replicas=$n" > "$tmp/pdb-n.yaml"
  [ "$(count '^kind: PodDisruptionBudget$' "$tmp/pdb-n.yaml")" = 0 ] && ok "replicas=$n: no PodDisruptionBudget" || bad "replicas=$n renders a budget"
done
resolvers "${scaled[@]}" --set resolvers.replicas=1 | grep -q '^      topologySpreadConstraints:$' && ok "replicas=1: the spread stays" || bad "replicas=1 lost the spread"
pdbs "${scaled[@]}" --set resolvers.replicas=2 | grep -q '^kind: PodDisruptionBudget$' && ok "replicas=2: a budget (the smallest number)" || bad "replicas=2 has no budget"

# 5. The switches are independent.
pdbs "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=false > "$tmp/pdb-off.yaml"
[ "$(count '^kind: PodDisruptionBudget$' "$tmp/pdb-off.yaml")" = 0 ] && ok "podDisruptionBudget.enabled=false: no budget" || bad "enabled=false still renders a budget"
pdbs "${scaled[@]}" --set resolvers.podDisruptionBudget=null > "$tmp/pdb-null.yaml"
[ "$(count '^kind: PodDisruptionBudget$' "$tmp/pdb-null.yaml")" = 0 ] && ok "podDisruptionBudget=null (key deleted): renders, no budget" || bad "podDisruptionBudget=null renders a budget"
resolvers "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=false | grep -q '^      topologySpreadConstraints:$' && ok "...and the spread stays" || bad "the spread went with the budget"
resolvers "${scaled[@]}" --set resolvers.spread.enabled=false > "$tmp/deploy-nospread.yaml"
grep -q 'topologySpreadConstraints' "$tmp/deploy-nospread.yaml" && bad "spread.enabled=false still renders a spread" || ok "spread.enabled=false: no spread"
pdbs "${scaled[@]}" --set resolvers.spread.enabled=false | grep -q '^kind: PodDisruptionBudget$' && ok "...and the budget stays" || bad "the budget went with the spread"

# 6. Values: the other number, a percent, minAvailable, a custom spread; refusals naming the key.
pdbs "${scaled[@]}" --set resolvers.podDisruptionBudget.maxUnavailable=2 | grep -q '^  maxUnavailable: 2$' && ok "maxUnavailable=2" || bad "maxUnavailable=2"
pdbs "${scaled[@]}" --set-string resolvers.podDisruptionBudget.maxUnavailable=50% | grep -q '^  maxUnavailable: "50%"$' && ok "maxUnavailable=50% is quoted" || bad "maxUnavailable=50%"
pdbs "${scaled[@]}" --set resolvers.podDisruptionBudget.minAvailable=1 > "$tmp/pdb-min.yaml"
{ grep -q '^  minAvailable: 1$' "$tmp/pdb-min.yaml" && ! grep -q 'maxUnavailable' "$tmp/pdb-min.yaml"; } && ok "minAvailable=1 alone: minAvailable only" || bad "minAvailable=1: $(cat "$tmp/pdb-min.yaml")"
pdbs "${scaled[@]}" --set-string resolvers.podDisruptionBudget.minAvailable=50% | grep -q '^  minAvailable: "50%"$' && ok "minAvailable=50% is quoted" || bad "minAvailable=50%"
refused "both maxUnavailable and minAvailable" "resolvers.podDisruptionBudget" "${scaled[@]}" --set resolvers.podDisruptionBudget.maxUnavailable=1 --set resolvers.podDisruptionBudget.minAvailable=1
refused "enabled=maybe" "resolvers.podDisruptionBudget.enabled" "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=maybe
refused "enabled=auto (the old design's word)" "resolvers.podDisruptionBudget.enabled" "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=auto
refused "maxUnavailable=lots" "maxUnavailable" "${scaled[@]}" --set resolvers.podDisruptionBudget.maxUnavailable=lots
refused "spread.whenUnsatisfiable=sometimes" "whenUnsatisfiable" "${scaled[@]}" --set resolvers.spread.whenUnsatisfiable=sometimes
resolvers "${scaled[@]}" --set resolvers.spread.maxSkew=2 --set resolvers.spread.topologyKey=topology.kubernetes.io/zone --set resolvers.spread.whenUnsatisfiable=DoNotSchedule \
  | block '      topologySpreadConstraints:' > "$tmp/spread-custom.got"
{ grep -q 'maxSkew: 2$' "$tmp/spread-custom.got" && grep -q 'topologyKey: topology.kubernetes.io/zone$' "$tmp/spread-custom.got" && grep -q 'whenUnsatisfiable: DoNotSchedule$' "$tmp/spread-custom.got"; } \
  && ok "a custom spread (zone, skew 2, DoNotSchedule)" || bad "custom spread: $(cat "$tmp/spread-custom.got")"
cat > "$tmp/affinity.yaml" <<'EOF'
resolvers:
  affinity:
    podAntiAffinity:
      preferredDuringSchedulingIgnoredDuringExecution:
        - weight: 1
          podAffinityTerm:
            topologyKey: kubernetes.io/hostname
            labelSelector: { matchLabels: { app.kubernetes.io/component: resolver } }
EOF
resolvers "${scaled[@]}" -f "$tmp/affinity.yaml" > "$tmp/deploy-aff.yaml"
{ grep -q '^      affinity:$' "$tmp/deploy-aff.yaml" && grep -q '^      topologySpreadConstraints:$' "$tmp/deploy-aff.yaml"; } \
  && ok "resolvers.affinity still works next to the spread" || bad "affinity and spread together"

# 7. A DaemonSet runs one pod per node: no budget, no spread, with the default and with an explicit true.
for extra in "" "--set resolvers.podDisruptionBudget.enabled=true --set resolvers.spread.enabled=true"; do
  # shellcheck disable=SC2086
  render "${scaled[@]}" --set resolvers.kind=DaemonSet $extra > "$tmp/ds.yaml"
  { [ "$(count '^kind: PodDisruptionBudget$' "$tmp/ds.yaml")" = 0 ] && [ "$(count 'topologySpreadConstraints' "$tmp/ds.yaml")" = 0 ] && grep -q '^kind: DaemonSet$' "$tmp/ds.yaml"; } \
    && ok "DaemonSet${extra:+, explicit true}: no budget, no spread" || bad "DaemonSet${extra:+, explicit true} renders a budget or a spread"
done

# 8. The controller (or the allInOne pod): a budget only when asked for.
pdbs "${scaled[@]}" > "$tmp/c-default.yaml"
count '^  name: ha-telltale$' "$tmp/c-default.yaml" | grep -qx 0 && ok "scaled: no controller budget by default" || bad "a controller budget by default"
pdbs --set podDisruptionBudget.enabled=true > "$tmp/c-aio.yaml"
[ "$(count '^kind: PodDisruptionBudget$' "$tmp/c-aio.yaml")" = 1 ] && grep -q '^  name: ha-telltale$' "$tmp/c-aio.yaml" && grep -q '^  minAvailable: 1$' "$tmp/c-aio.yaml" \
  && ok "allInOne, podDisruptionBudget.enabled: one budget, minAvailable: 1" || bad "allInOne controller budget: $(cat "$tmp/c-aio.yaml")"
block '  selector:' < "$tmp/c-aio.yaml" > "$tmp/c-aio-selector.txt"
render --show-only templates/statefulset.yaml | block '  selector:' > "$tmp/sts-selector.txt"
same "the controller budget selects the StatefulSet's pod" "$tmp/sts-selector.txt" "$tmp/c-aio-selector.txt"
pdbs "${scaled[@]}" --set podDisruptionBudget.enabled=true > "$tmp/c-both.yaml"
[ "$(count '^kind: PodDisruptionBudget$' "$tmp/c-both.yaml")" = 2 ] && ok "scaled with both: two budgets" || bad "scaled with both: $(count '^kind: PodDisruptionBudget$' "$tmp/c-both.yaml")"
doc ha-telltale < "$tmp/c-both.yaml" | block '  selector:' | grep -q 'component: all' && ok "...the controller's selects component all" || bad "the controller's selector"
pdbs --set podDisruptionBudget.enabled=true --set podDisruptionBudget.minAvailable=0 | grep -q '^  minAvailable: 0$' && ok "minAvailable=0 is kept" || bad "minAvailable=0 was dropped"
refused "podDisruptionBudget.enabled=maybe" "podDisruptionBudget" --set podDisruptionBudget.enabled=maybe

# 9. What else changes with the defaults, in mode: scaled: only the budget and the spread appear.
render "${scaled[@]}" > "$tmp/s-default.yaml"
render "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=false --set resolvers.spread.enabled=false > "$tmp/s-off.yaml"
diff "$tmp/s-off.yaml" "$tmp/s-default.yaml" > "$tmp/s.diff" || true
if [ "$(grep -c '^<' "$tmp/s.diff")" = 0 ]; then
  ok "scaled: the defaults only add lines (the budget and the spread)"
else
  bad "scaled: the defaults changed or removed lines"; grep '^<' "$tmp/s.diff" | head
fi
python3 -I - "$tmp/s-off.yaml" "$tmp/s-default.yaml" <<'PY' && ok "scaled: the new lines are the PodDisruptionBudget document and the spread block, nothing else" || bad "scaled: unexpected added lines"
import difflib, sys
a, b = (open(p).read().splitlines() for p in sys.argv[1:3])
added = [l[1:] for l in difflib.unified_diff(a, b, lineterm="", n=0) if l.startswith("+") and not l.startswith("+++")]
text = "\n".join(added)
assert "kind: PodDisruptionBudget" in text and "topologySpreadConstraints" in text, text
# Nothing that is not part of the two additions: no image, replicas, strategy, env or checksum line.
for word in ("image:", "replicas:", "strategy:", "TELLTALE_", "checksum/config", "kind: Deployment", "kind: StatefulSet"):
    assert word not in text, word
PY
configmap_of() { render "$@" --show-only templates/configmap.yaml; }
configmap_of "${scaled[@]}" > "$tmp/cm-default.yaml"
configmap_of "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=false --set resolvers.spread.enabled=false > "$tmp/cm-off.yaml"
same "scaled: the ConfigMap (every file) is the same with and without the budget and the spread" "$tmp/cm-off.yaml" "$tmp/cm-default.yaml"
grep -q 'checksum/config' "$tmp/s-default.yaml" && python3 -I -c 'import sys,re
a = re.findall(r"checksum/config: (\S+)", open(sys.argv[1]).read()); b = re.findall(r"checksum/config: (\S+)", open(sys.argv[2]).read())
sys.exit(0 if a == b and a else 1)' "$tmp/s-off.yaml" "$tmp/s-default.yaml" \
  && ok "scaled: the config checksums on the pods do not change (the resolver pods roll once, for the spread)" || bad "scaled: a config checksum changed"

# 10. No HPA and no lookup for any of this.
if grep -rn --include='*.yaml' 'HorizontalPodAutoscaler' "$here/telltale/templates" > /dev/null; then bad "a HorizontalPodAutoscaler template"; else ok "no HorizontalPodAutoscaler in the chart"; fi
#   The budget logic lives in _helpers.tpl and NOTES.txt too (cluster-secret.yaml has an older `lookup`
#   of its own, so the files are listed by name).
lookup_files=(pdb.yaml resolvers.yaml configmap.yaml NOTES.txt _helpers.tpl)
for f in "${lookup_files[@]}"; do [ -f "$here/telltale/templates/$f" ] || bad "templates/$f is missing"; done
if (cd "$here/telltale/templates" && grep -n 'lookup' "${lookup_files[@]}") > /dev/null; then bad "a lookup in ${lookup_files[*]}"; else ok "no lookup in ${lookup_files[*]}"; fi
# The chart's CI values for a two-pod Deployment.
if [ -f "$here/telltale/ci/ha-values.yaml" ]; then
  render -f "$here/telltale/ci/ha-values.yaml" --set cluster.bootstrapSecret.existingSecret=join --show-only templates/pdb.yaml | grep -q '^kind: PodDisruptionBudget$' \
    && ok "ci/ha-values.yaml renders the budget" || bad "ci/ha-values.yaml has no budget"
else
  bad "ci/ha-values.yaml is missing"
fi

# 11. The install notes: what is said when the budget renders, is skipped, or isn't used.
cp -r "$here/telltale" "$tmp/chart"
{
  echo '{{- define "zz.notes" -}}'
  cat "$tmp/chart/templates/NOTES.txt"
  echo '{{- end -}}'
  cat <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: zz-notes
data:
  notes: |
{{ include "zz.notes" . | indent 4 }}
EOF
} > "$tmp/chart/templates/zz-notes.yaml"
rm "$tmp/chart/templates/NOTES.txt"
text() { # present|absent "label" "text" <helm arguments...>
  local want=$1 label=$2 needle=$3 out got
  shift 3
  if ! out=$(helm template ha "$tmp/chart" --kube-version 1.31.0 --show-only templates/zz-notes.yaml "$@" 2>&1); then
    echo "FAIL: $label: helm failed"; echo "$out" | tail -5; fail=1; return
  fi
  if grep -qF -- "$needle" <<<"$out"; then got=present; else got=absent; fi
  if [ "$got" = "$want" ]; then echo "ok:   $label"; else echo "FAIL: $label: '$needle' is $got"; fail=1; fi
}
text present "notes: scaled says a budget protects the resolver pods and what a single node does" "set resolvers.podDisruptionBudget.enabled: false" "${scaled[@]}"
text present "notes: ...and that the spread places them apart"                       "soft spread" "${scaled[@]}"
text absent  "notes: allInOne says nothing about a budget"                           "PodDisruptionBudget"
text absent  "notes: scaled with the budget off: no budget paragraph"                "set resolvers.podDisruptionBudget.enabled: false" "${scaled[@]}" --set resolvers.podDisruptionBudget.enabled=false
text present "notes: replicas=1: the budget is skipped, and why"                     "resolvers.replicas is under 2" "${scaled[@]}" --set resolvers.replicas=1
text absent  "notes: replicas=3: nothing about skipping"                             "resolvers.replicas is under 2" "${scaled[@]}" --set resolvers.replicas=3
text present "notes: a DaemonSet says the budget and the spread are not used"        "resolvers.podDisruptionBudget and resolvers.spread are not used" "${scaled[@]}" --set resolvers.kind=DaemonSet
text absent  "notes: a Deployment doesn't say they are unused"                       "resolvers.podDisruptionBudget and resolvers.spread are not used" "${scaled[@]}"
text present "notes: the controller budget warns what it does to a drain"            "PodDisruptionBudget of the controller" --set podDisruptionBudget.enabled=true
text absent  "notes: no controller budget, no warning"                               "PodDisruptionBudget of the controller" "${scaled[@]}"

exit "$fail"
