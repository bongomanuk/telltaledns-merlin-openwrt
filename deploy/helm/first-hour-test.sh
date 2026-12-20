#!/usr/bin/env bash
# REQ: OPS-002, UPS-004, UPS-007 (ADR-295, T62.1). The chart's first hour, with `helm template` only:
#   - a release whose `config` names no upstream answers external names like a native install: the
#     installer's default set (presets/upstreams.toml, `cloudflare-quad9-tls`) is added to the same
#     file as `config`; one that names an upstream or an upstream group gets none (its ConfigMap equals the
#     one with the opt-out, which carries the query-log cap of section 9 on a chart-created volume);
#   - `defaultUpstreams.set: ""` keeps none, and the install notes say so;
#   - the install notes: forwarding, a check before pointing clients at it, plain-HTTP Ingress and
#     a LoadBalancer reachable from outside, with no failure when a key they read is missing;
#   - the query-log size cap follows the volume, and the pods' ship interval is a key only.
# Needs helm and python3 (tomllib: Python 3.11 or later).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
# A Secret of the user's own: the generated join secret is random, so two renders would differ.
scaled=(--set mode=scaled --set cluster.bootstrapSecret.existingSecret=join)
render() { helm template fh "$here/telltale" -n dns "$@"; }
configmap() { render "$@" --show-only templates/configmap.yaml; }
# The text of one file of a rendered ConfigMap: file <name> < configmap
cm_file() {
  awk -v want="  $1: |" '$0 == want { on = 1; next } on && /^  [^ ]/ { exit } on { sub(/^    /, ""); print }'
}
values_toml() { configmap "$@" | cm_file 10-values.toml; }
same() { # label file file
  if diff -u "$2" "$3" > "$tmp/diff"; then ok "$1"; else bad "$1"; head -40 "$tmp/diff"; fi
}
same_trimmed() { # label file file: equal but for blank space at the end (mode: scaled ends the file with some)
  if python3 -I -c 'import sys; sys.exit(0 if open(sys.argv[1]).read().rstrip() == open(sys.argv[2]).read().rstrip() else 1)' "$2" "$3"; then
    ok "$1"
  else
    bad "$1"; diff -u "$2" "$3" | head -40
  fi
}
# A values file whose `config` is the text on stdin.
config_file() { # path
  { echo 'config: |'; sed 's/^/  /'; } > "$1"
}

# What the TOML text holds: upstream names, group names, their members and strategy, as JSON.
cat > "$tmp/shape.py" <<'PY'
import json, sys, tomllib
t = tomllib.loads(sys.stdin.read())
ups = t.get("upstream", [])
names = [u["name"] for u in ups]
assert len(names) == len(set(names)), "duplicate upstream names: %s" % names
print(json.dumps({"upstream": ups, "group": t.get("upstream_group", []), "route": t.get("route", [])}))
PY
shape() { python3 -I "$tmp/shape.py"; }

# Holds the preset set's entries and its group `default` equal to the rendered TOML on stdin (the
# catalog is the one source of truth: presets/upstreams.toml is held equal to the installer).
cat > "$tmp/preset.py" <<'PY'
import json, sys, tomllib
want_id, shape = sys.argv[1], json.loads(sys.argv[2])
cat = tomllib.load(open(sys.argv[3], "rb"))
(s,) = [s for s in cat["set"] if s["id"] == want_id]
got = {u["name"]: u for u in shape["upstream"]}
for e in s["entry"]:
    g = got.get(e["name"])
    assert g is not None, "upstream %s is missing" % e["name"]
    for k in ("url", "tls_server_name", "bootstrap"):
        assert g.get(k) == e.get(k), "%s.%s: %r, the preset has %r" % (e["name"], k, g.get(k), e.get(k))
names = [e["name"] for e in s["entry"]]
(grp,) = [g for g in shape["group"] if g["name"] == "default"]
assert grp["members"] == names, "group default members %r, the preset has %r" % (grp["members"], names)
assert grp["strategy"] == s["strategy"], "group default strategy %r, the preset has %r" % (grp["strategy"], s["strategy"])
assert len(shape["upstream"]) == len(names) and len(shape["group"]) == 1, "more than the preset's entries: %r" % shape
PY
preset_equal() { # label preset-id toml-file
  local sh
  if ! sh=$(shape < "$3" 2>&1); then bad "$1: $sh"; return; fi
  if out=$(python3 -I "$tmp/preset.py" "$2" "$sh" "$repo/presets/upstreams.toml" 2>&1); then ok "$1"; else bad "$1: $out"; fi
}
no_upstream() { # label toml-file
  if grep -Eq '^[[:space:]]*\[\[[[:space:]]*upstream' "$2"; then bad "$1: an upstream is rendered"; else ok "$1"; fi
}

# 1. The default install forwards, with the installer's default set.
values_toml > "$tmp/v-default.toml"
preset_equal "default values: cloudflare, quad9 and the group default equal the preset cloudflare-quad9-tls" cloudflare-quad9-tls "$tmp/v-default.toml"
grep -q '^\[node\]$' "$tmp/v-default.toml" && ok "the user's config is still there, first" || bad "the config was lost"
[ "$(grep -c '^\[\[upstream\]\]$' "$tmp/v-default.toml")" = 2 ] && ok "two upstreams, once" || bad "upstreams rendered: $(grep -c 'upstream' "$tmp/v-default.toml")"

# 2. The same in mode: scaled (the pods read the ConfigMap's one 10-values.toml).
values_toml "${scaled[@]}" > "$tmp/v-scaled.toml"
same_trimmed "scaled: the same 10-values.toml" "$tmp/v-default.toml" "$tmp/v-scaled.toml"

# 3. A config that names an upstream or a group gets no default set: its ConfigMap equals the one of the
#    same values with the opt-out (not 0.13.0's: both carry the query-log cap of section 9), and its
#    10-values.toml is the config, verbatim.
cat > "$tmp/own-upstream.toml" <<'EOF'
[[upstream]]
name = "mine"
url = "udp://192.0.2.1"

[[upstream_group]]
name = "default"
members = ["mine"]
EOF
cat > "$tmp/own-spaced.toml" <<'EOF'
[[ upstream ]]
name = "cloudflare"
url = "udp://192.0.2.1"

[[ upstream_group ]]
name = "default"
members = ["cloudflare"]
EOF
cat > "$tmp/own-group-only.toml" <<'EOF'
[[upstream_group]]
name = "default"
members = ["from-the-web-ui"]
EOF
cat > "$tmp/own-inline.toml" <<'EOF'
upstream = [
  { name = "inline", url = "udp://192.0.2.2" },
]
upstream_group = [
  { name = "default", members = ["inline"] },
]
EOF
cat > "$tmp/own-inline-compact.toml" <<'EOF'
upstream=[{ name = "cloudflare", url = "udp://192.0.2.3" }]
EOF
cat > "$tmp/own-indented.toml" <<'EOF'
[node]

  [[upstream]]
  name = "indented"
  url = "udp://192.0.2.4"
EOF
for c in own-upstream own-spaced own-group-only own-inline own-inline-compact own-indented; do
  config_file "$tmp/$c.yaml" < "$tmp/$c.toml"
  configmap -f "$tmp/$c.yaml" > "$tmp/cm-$c.yaml"
  configmap -f "$tmp/$c.yaml" --set defaultUpstreams.set= > "$tmp/cm-$c-off.yaml"
  same "$c: the ConfigMap equals the one with defaultUpstreams.set empty, byte for byte" "$tmp/cm-$c-off.yaml" "$tmp/cm-$c.yaml"
  cm_file 10-values.toml < "$tmp/cm-$c.yaml" > "$tmp/v-$c.toml"
  if python3 -I -c 'import sys; a = open(sys.argv[1]).read().rstrip(); b = open(sys.argv[2]).read().rstrip(); sys.exit(0 if a == b else 1)' "$tmp/$c.toml" "$tmp/v-$c.toml"; then
    ok "$c: 10-values.toml is the config, verbatim (no defaults added)"
  else
    bad "$c: 10-values.toml is not the config verbatim"; diff -u "$tmp/$c.toml" "$tmp/v-$c.toml" | head -20
  fi
  # And the same in mode: scaled: the ConfigMap's 10-values.toml.
  configmap "${scaled[@]}" -f "$tmp/$c.yaml" | cm_file 10-values.toml > "$tmp/v-$c-scaled.toml"
  same_trimmed "$c: scaled renders the same file" "$tmp/v-$c.toml" "$tmp/v-$c-scaled.toml"
done

# 4. What is NOT an upstream of its own: a comment, a route's upstream_group, a client group's key.
cat > "$tmp/comment-only.toml" <<'EOF'
[node]
# [[upstream]]
#   upstream = [ { name = "x", url = "udp://192.0.2.9" } ]
EOF
cat > "$tmp/route-only.toml" <<'EOF'
[[route]]
match_suffix = ["corp.example"]
upstream_group = "corp"

  [[route]]
  match_suffix = ["lab.example"]
  upstream_group = "lab"
EOF
cat > "$tmp/string-key.toml" <<'EOF'
[[record]]
name = "upstream.home.arpa"
type = "TXT"
value = "upstream = [ not a table ]"
EOF
for c in comment-only route-only string-key; do
  config_file "$tmp/$c.yaml" < "$tmp/$c.toml"
  values_toml -f "$tmp/$c.yaml" > "$tmp/v-$c.toml"
  # The record whose text mentions `upstream = [` begins with spaces in no line: the quote hides it.
  if [ "$c" = string-key ]; then
    grep -q '^\[\[upstream\]\]$' "$tmp/v-$c.toml" && ok "$c: a value that mentions upstream is not an upstream: the defaults are added" \
      || bad "$c: the defaults were not added"
    continue
  fi
  preset_equal "$c: the defaults are added, and the file still parses (names unique)" cloudflare-quad9-tls "$tmp/v-$c.toml"
done
grep -q 'upstream_group = "corp"' "$tmp/v-route-only.toml" && ok "route-only: the user's routes are still there" || bad "route-only: the routes were lost"

# 4b. The edges of the gate (what `telltale.configNamesUpstream` reads, and what it knows it doesn't):
#     - CRLF line ends: still an upstream of its own (the defaults stay out);
#     - a key that only starts with `upstream` (`upstreams = "x"`): not one (the defaults are added);
#     - the word at the start of a line inside a multi-line string: counted, so the defaults stay out
#       (the conservative false positive: nothing is added behind the user's back);
#     - a quoted key (`[["upstream"]]`): NOT read, a documented limit. The defaults are added next to it.
cat > "$tmp/crlf.json" <<'EOF'
{"config": "[node]\r\n\r\n[[upstream]]\r\nname = \"mine\"\r\nurl = \"udp://192.0.2.1\"\r\n"}
EOF
configmap -f "$tmp/crlf.json" > "$tmp/cm-crlf.yaml"
configmap -f "$tmp/crlf.json" --set defaultUpstreams.set= > "$tmp/cm-crlf-off.yaml"
same "CRLF line ends: an upstream of its own, the ConfigMap equals the opt-out's" "$tmp/cm-crlf-off.yaml" "$tmp/cm-crlf.yaml"
grep -q 'cloudflare' "$tmp/cm-crlf.yaml" && bad "CRLF: the defaults were added" || ok "CRLF: no defaults added"
cat > "$tmp/plural.toml" <<'EOF'
[node]
upstreams = "not the key"
EOF
config_file "$tmp/plural.yaml" < "$tmp/plural.toml"
values_toml -f "$tmp/plural.yaml" > "$tmp/v-plural.toml"
preset_equal "a key that only starts with upstream (upstreams = ...): the defaults are added" cloudflare-quad9-tls "$tmp/v-plural.toml"
cat > "$tmp/multiline.toml" <<'EOF'
[[record]]
name = "note.home.arpa"
type = "TXT"
value = """
[[upstream]]
"""
EOF
config_file "$tmp/multiline.yaml" < "$tmp/multiline.toml"
values_toml -f "$tmp/multiline.yaml" > "$tmp/v-multiline.toml"
if grep -q 'cloudflare' "$tmp/v-multiline.toml"; then
  bad "a multi-line string with [[upstream]] at a line start: the defaults were added"
else
  ok "a multi-line string with [[upstream]] at a line start: counted, no defaults (known, conservative)"
fi
cat > "$tmp/quoted.toml" <<'EOF'
[["upstream"]]
name = "quoted"
url = "udp://192.0.2.7"
EOF
config_file "$tmp/quoted.yaml" < "$tmp/quoted.toml"
values_toml -f "$tmp/quoted.yaml" > "$tmp/v-quoted.toml"
[ "$(grep -c '^\[\[upstream\]\]$' "$tmp/v-quoted.toml")" = 2 ] && grep -q '^\[\["upstream"\]\]$' "$tmp/v-quoted.toml" \
  && ok "a quoted key ([[\"upstream\"]]) is not read: the defaults are added next to it (documented limit)" \
  || bad "quoted key: $(grep -c 'upstream' "$tmp/v-quoted.toml") lines"

# 5. The opt-out keeps none, and says so.
values_toml --set defaultUpstreams.set= > "$tmp/v-off.toml"
no_upstream "defaultUpstreams.set empty: no upstream is rendered" "$tmp/v-off.toml"
python3 -I -c 'import sys; a = open(sys.argv[1]).read().rstrip(); sys.exit(0 if a == "[node]\n# workers = 0  # auto: CPU limit or cores" else 1)' "$tmp/v-off.toml" \
  && ok "the opt-out renders the default config in 10-values.toml and nothing else (what 0.13.0 rendered there)" || { bad "the opt-out changed the file"; cat "$tmp/v-off.toml"; }

# 6. The other set, and a set that doesn't exist.
values_toml --set defaultUpstreams.set=cloudflare-quad9-plain > "$tmp/v-plain.toml"
preset_equal "set cloudflare-quad9-plain equals the preset" cloudflare-quad9-plain "$tmp/v-plain.toml"
for v in bogus cloudflare-tls "Cloudflare-Quad9-TLS"; do
  if out=$(render --set "defaultUpstreams.set=$v" 2>&1); then
    bad "defaultUpstreams.set=$v rendered"
  elif grep -q 'defaultUpstreams' <<<"$out"; then
    ok "defaultUpstreams.set=$v is refused, naming the key"
  else
    bad "defaultUpstreams.set=$v was refused without naming the key: $out"
  fi
done

# 7. With the Kubernetes block, the defaults and the chart's own entries add up in one file.
values_toml --set kubernetes.enabled=true --set kubernetes.clusterDns=10.96.0.10 > "$tmp/v-kube.toml"
if sh=$(shape < "$tmp/v-kube.toml" 2>&1) && python3 -I - "$sh" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
assert [u["name"] for u in s["upstream"]] == ["cloudflare", "quad9", "kubernetes-dns"], s["upstream"]
assert sorted(g["name"] for g in s["group"]) == ["default", "kubernetes"], s["group"]
assert len(s["route"]) == 1 and s["route"][0]["upstream_group"] == "kubernetes", s["route"]
PY
then ok "kubernetes.enabled: cloudflare, quad9 and kubernetes-dns; groups default and kubernetes; one route"
else bad "kubernetes.enabled: $sh"; fi
# With an upstream of the user's own, the Kubernetes block still appends and the defaults stay out.
config_file "$tmp/own-for-kube.yaml" < "$tmp/own-upstream.toml"
values_toml -f "$tmp/own-for-kube.yaml" --set kubernetes.enabled=true --set kubernetes.clusterDns=10.96.0.10 > "$tmp/v-kube-own.toml"
if sh=$(shape < "$tmp/v-kube-own.toml" 2>&1) && python3 -I - "$sh" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
assert [u["name"] for u in s["upstream"]] == ["mine", "kubernetes-dns"], s["upstream"]
PY
then ok "kubernetes.enabled with an upstream of its own: no defaults, the chart's entry appended"
else bad "kubernetes.enabled with an upstream of its own: $sh"; fi

# 8. The install notes. `helm template` doesn't print NOTES.txt: render it from a copy of the chart
#    whose NOTES.txt is wrapped in a ConfigMap template (the technique of notes-test.sh).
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
# text present|absent "label" "text" <helm arguments...>
text() {
  local want=$1 label=$2 needle=$3 out got
  shift 3
  if ! out=$(helm template fh "$tmp/chart" --show-only templates/zz-notes.yaml "$@" 2>&1); then
    echo "FAIL: $label: helm failed"; echo "$out" | tail -5; fail=1; return
  fi
  if ! grep -q "TelltaleDNS is starting" <<<"$out"; then echo "FAIL: $label: the notes did not render"; fail=1; return; fi
  if grep -qF -- "$needle" <<<"$out"; then got=present; else got=absent; fi
  if [ "$got" = "$want" ]; then echo "ok:   $label"; else echo "FAIL: $label: '$needle' is $got"; fail=1; fi
}
text present "notes: forwarding line for the default install"           "Forwarding: names this release does not answer itself go to Cloudflare and Quad9"
text absent  "notes: no 'No upstream' line for the default install"      "No upstream is configured"
text present "notes: the check before pointing clients at it"           "dig @"
text present "notes: the check also with a ClusterIP Service"          "dig @" --set service.dns.type=ClusterIP
text absent  "notes: no forwarding line when config has an upstream"    "Forwarding: names this release" -f "$tmp/own-upstream.yaml"
text absent  "notes: no 'No upstream' line when config has an upstream" "No upstream is configured" -f "$tmp/own-upstream.yaml"
text present "notes: the opt-out says no upstream is configured"        "No upstream is configured" --set defaultUpstreams.set=
text absent  "notes: the opt-out has no forwarding line"                "Forwarding: names this release" --set defaultUpstreams.set=
text absent  "notes: the opt-out with an upstream of its own is quiet"  "No upstream is configured" --set defaultUpstreams.set= -f "$tmp/own-upstream.yaml"
text present "notes: the plain set is named"                            "plain DNS" --set defaultUpstreams.set=cloudflare-quad9-plain

text present "notes: an Ingress without tls is plain HTTP"              "http://notes.example/" --set ingress.enabled=true --set ingress.host=notes.example
text present "notes: and says what to set"                              "ingress.tls.secretName" --set ingress.enabled=true --set ingress.host=notes.example
text absent  "notes: an Ingress with tls prints https only"             "http://notes.example/" --set ingress.enabled=true --set ingress.host=notes.example --set ingress.tls.secretName=x
text present "notes: an Ingress with tls prints the https address"      "https://notes.example/" --set ingress.enabled=true --set ingress.host=notes.example --set ingress.tls.secretName=x
text absent  "notes: an Ingress with tls has no plain-HTTP sentence"    "serves plain HTTP" --set ingress.enabled=true --set ingress.host=notes.example --set ingress.tls.secretName=x
text present "notes: the first-admin section says the web UI is plain HTTP" "The web UI is plain HTTP unless"
text present "notes: a LoadBalancer DNS Service says who may reach it"  "[access] allowed_networks"
text absent  "notes: no LoadBalancer line with dnsFrom set"             "[access] allowed_networks" --set 'networkPolicy.dnsFrom={192.168.0.0/16}'
text absent  "notes: no LoadBalancer line with a ClusterIP Service"     "[access] allowed_networks" --set service.dns.type=ClusterIP

# autoscaling: the chart ships no key for it, so the notes must not read one that isn't there.
text absent  "notes: render without an autoscaling key"                 "not used by this chart"
text present "notes: autoscaling.enabled prints the line"               "not used by this chart" --set autoscaling.enabled=true
text absent  "notes: autoscaling.enabled=false prints nothing"          "not used by this chart" --set autoscaling.enabled=false
text absent  "notes: autoscaling as a plain true does not fail the render" "not used by this chart" --set autoscaling=true
text absent  "notes: an empty autoscaling map prints nothing"           "not used by this chart" --set-json 'autoscaling={}'
text absent  "notes: podDisruptionBudget null does not fail the render" "PodDisruptionBudget of the controller" --set podDisruptionBudget=null
text absent  "notes: defaultUpstreams null does not fail the render"    "Forwarding: names this release" --set defaultUpstreams=null
text absent  "notes: resolvers.podDisruptionBudget null does not fail the render" "Resolver pods: a PodDisruptionBudget" --set mode=scaled --set resolvers.podDisruptionBudget=null

# 9. REQ: OBS-003, OPS-002 (ADR-295) — the query log is capped at half of a small volume (a third in mode: scaled;
#    never more than the node's 2 GiB default, never under 64 MiB), written in 00-chart.toml, where a user's
#    config overrides it. A volume of 4Gi or more (6Gi in mode: scaled) renders no cap, as 0.13.0 did.
qlog_line() { # the retention_bytes line of 00-chart.toml for these arguments ('' for none)
  configmap "$@" | cm_file 00-chart.toml | grep '^retention_bytes = ' || true
}
qlog() { # label want <helm arguments...>
  local label=$1 want=$2 got
  shift 2
  got=$(qlog_line "$@")
  if [ "$got" = "$want" ]; then ok "qlog: $label"; else bad "qlog: $label: wanted '$want', got '$got'"; fi
}
qlog "allInOne, the default 2Gi volume: half, 1 GiB" 'retention_bytes = 1073741824'
qlog "allInOne 3Gi: 1.5 GiB"                        'retention_bytes = 1610612736' --set persistence.size=3Gi
qlog "allInOne 500Mi: 250 MiB"                      'retention_bytes = 262144000' --set persistence.size=500Mi
qlog "allInOne 3G (decimal): 1.5 GB"                'retention_bytes = 1500000000' --set persistence.size=3G
qlog "allInOne 100Mi: the 64 MiB floor"             'retention_bytes = 67108864' --set persistence.size=100Mi
qlog "allInOne 4Gi: half is 2 GiB, the node's default: no line" ''   --set persistence.size=4Gi
qlog "allInOne 10Gi: no line (the node's default stays)" ''   --set persistence.size=10Gi
qlog "allInOne 5G: no line"                         ''   --set persistence.size=5G
# Scaled: a third (the shipped logs get a budget of their own next to the controller's log).
qlog "scaled, the default 2Gi volume: a third, 715827882" 'retention_bytes = 715827882' "${scaled[@]}"
qlog "scaled 3Gi: a third is 1 GiB"                 'retention_bytes = 1073741824' "${scaled[@]}" --set persistence.size=3Gi
qlog "scaled 4Gi: a third is 1431655765 (a line, where allInOne has none)" 'retention_bytes = 1431655765' "${scaled[@]}" --set persistence.size=4Gi
qlog "scaled 5Gi: a third is 1789569706"            'retention_bytes = 1789569706' "${scaled[@]}" --set persistence.size=5Gi
qlog "scaled 6Gi: a third is 2 GiB, the node's default: no line" '' "${scaled[@]}" --set persistence.size=6Gi
qlog "scaled 10Gi: no line"                         ''   "${scaled[@]}" --set persistence.size=10Gi
qlog "scaled 500Mi: 174762666"                      'retention_bytes = 174762666' "${scaled[@]}" --set persistence.size=500Mi
qlog "scaled 100Mi: the 64 MiB floor"               'retention_bytes = 67108864' "${scaled[@]}" --set persistence.size=100Mi
qlog "scaled 6G (decimal): a third is 2 GB, under 2 GiB: a line" 'retention_bytes = 2000000000' "${scaled[@]}" --set persistence.size=6G
qlog "scaled with an existing claim: no line"       ''   "${scaled[@]}" --set persistence.existingClaim=mine
qlog "scaled without persistence: no line"          ''   "${scaled[@]}" --set persistence.enabled=false
qlog "scaled: qlog.retentionBytes beats the automatic cap" 'retention_bytes = "512MiB"' "${scaled[@]}" --set qlog.retentionBytes=512MiB
qlog "1Ti and 1T: no line"                          ''   --set persistence.size=1Ti
qlog "1.5Gi (not a plain quantity): no line"        ''   --set persistence.size=1.5Gi
qlog "a leading zero (010Mi): no line"              ''   --set persistence.size=010Mi
qlog "0Gi: no line"                                 ''   --set persistence.size=0Gi
qlog "an existing claim (its size is unknown): no line" ''   --set persistence.existingClaim=mine
qlog "no persistence (an emptyDir): no line"        ''   --set persistence.enabled=false
qlog "qlog.retentionBytes=512MiB is written as given" 'retention_bytes = "512MiB"' --set qlog.retentionBytes=512MiB
qlog "qlog.retentionBytes beats the automatic cap on a small volume" 'retention_bytes = "3GiB"' --set qlog.retentionBytes=3GiB
qlog "qlog.retentionBytes as an integer"            'retention_bytes = 1073741824' --set-json qlog.retentionBytes=1073741824
qlog "qlog.retentionBytes with an existing claim"   'retention_bytes = "512MiB"' --set persistence.existingClaim=mine --set qlog.retentionBytes=512MiB
cm_default=$(configmap)
if grep -qx '\[telemetry.qlog\]' <<<"$(cm_file 00-chart.toml <<<"$cm_default")" && ! grep -q 'retention_bytes' <<<"$(cm_file 10-values.toml <<<"$cm_default")"; then
  ok "qlog: the table is in 00-chart.toml, and not in 10-values.toml"
else
  bad "qlog: the table is not where the user's config can override it"
fi
if python3 -I -c 'import sys, tomllib; t = tomllib.loads(sys.stdin.read()); assert t["telemetry"]["qlog"]["retention_bytes"] == 1073741824 and "listen" in t["telemetry"]["metrics"] and t["api"]["listen"]' <<<"$(cm_file 00-chart.toml <<<"$cm_default")"; then
  ok "qlog: 00-chart.toml parses, and keeps [telemetry.metrics] and [api]"
else
  bad "qlog: 00-chart.toml does not parse as it should"
fi
# A volume at or over the threshold (4Gi allInOne, 6Gi scaled): no qlog text at all, so the ConfigMap is what
# 0.13.0 rendered, byte for byte (the same goes for an existing claim and for persistence.enabled=false).
configmap --set persistence.size=10Gi > "$tmp/cm-10gi.yaml"
if grep -q 'qlog' "$tmp/cm-10gi.yaml"; then bad "qlog: a 10Gi volume renders a qlog table"; else ok "qlog: a 10Gi volume renders no qlog table (the node's default stays)"; fi
configmap "${scaled[@]}" --set persistence.size=6Gi > "$tmp/cm-6gi-scaled.yaml"
if grep -q 'qlog' "$tmp/cm-6gi-scaled.yaml"; then bad "qlog: a scaled 6Gi volume renders a qlog table"; else ok "qlog: a scaled 6Gi volume renders no qlog table"; fi
configmap --set persistence.existingClaim=mine > "$tmp/cm-claim.yaml"
if grep -q 'qlog' "$tmp/cm-claim.yaml"; then bad "qlog: an existing claim renders a qlog table"; else ok "qlog: an existing claim renders no qlog table"; fi
for v in lots "-1" "5 XB" 12.5MiB; do
  if out=$(render --set "qlog.retentionBytes=$v" 2>&1); then
    bad "qlog.retentionBytes=$v rendered"
  elif grep -q 'qlog' <<<"$out"; then
    ok "qlog.retentionBytes=$v is refused, naming the key"
  else
    bad "qlog.retentionBytes=$v was refused without naming the key: $out"
  fi
done

# 10. REQ: CLU-007, OPS-002 (ADR-295) — resolvers.shipIntervalSeconds is a key only: unset (the default) writes
#     nothing, so the pods ship every 300 s as before; set, it is `[telemetry.ship] interval_secs` in the
#     resolver pods' own file (never the controller's, never in allInOne), and the node's minimum is 10.
configmap "${scaled[@]}" > "$tmp/cm-ship-default.yaml"
if grep -q 'interval_secs' "$tmp/cm-ship-default.yaml"; then bad "ship: the default renders interval_secs"; else ok "ship: the default writes no interval (the pods keep their 300 s)"; fi
configmap "${scaled[@]}" --set resolvers.shipIntervalSeconds=60 > "$tmp/cm-ship-60.yaml"
cm_file 20-resolver.toml < "$tmp/cm-ship-60.yaml" > "$tmp/ship-resolver.toml"
if python3 -I -c 'import sys, tomllib; t = tomllib.loads(sys.stdin.read()); assert t["telemetry"]["mode"] == "ship" and t["telemetry"]["ship"]["interval_secs"] == 60 and t["cluster"]["ephemeral"] is True' < "$tmp/ship-resolver.toml"; then
  ok "ship: shipIntervalSeconds=60 is [telemetry.ship] interval_secs = 60 in 20-resolver.toml, next to mode = ship"
else
  bad "ship: 20-resolver.toml: $(cat "$tmp/ship-resolver.toml")"
fi
[ "$(grep -c 'interval_secs' "$tmp/cm-ship-60.yaml")" = 1 ] && ok "ship: only 20-resolver.toml says it (not the controller's file, not 00-chart.toml)" || bad "ship: interval_secs appears $(grep -c 'interval_secs' "$tmp/cm-ship-60.yaml") times"
configmap --set resolvers.shipIntervalSeconds=60 | grep -q interval_secs && bad "ship: allInOne renders an interval" || ok "ship: allInOne renders no interval (it has no resolver pods)"
configmap "${scaled[@]}" --set resolvers.shipIntervalSeconds=10 | grep -q 'interval_secs = 10$' && ok "ship: 10 is accepted (the node's minimum)" || bad "ship: 10 was not rendered"
for v in 9 0 -5 lots 60.5; do
  if out=$(render "${scaled[@]}" --set "resolvers.shipIntervalSeconds=$v" 2>&1); then
    bad "resolvers.shipIntervalSeconds=$v rendered"
  elif grep -q 'shipIntervalSeconds' <<<"$out"; then
    ok "resolvers.shipIntervalSeconds=$v is refused, naming the key"
  else
    bad "resolvers.shipIntervalSeconds=$v was refused without naming the key: $out"
  fi
done

exit "$fail"
