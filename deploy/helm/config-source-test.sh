#!/usr/bin/env bash
# REQ: OPS-005, OPS-002 (ADR-280, T53.8). `configSource` with `helm template` only: empty writes nothing
# (the render is what it was, byte for byte), `file` and `gitops` write `[cluster] config_source` in the
# chart's own settings file, and any other value is refused by the schema.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fail=0
ok() { echo "ok:   $*"; }
bad() { echo "FAIL: $*"; fail=1; }
# A Secret of the user's own: the generated join secret is random, so two renders would differ.
scaled=(--set mode=scaled --set cluster.bootstrapSecret.existingSecret=join)
render() { helm template cs "$here/telltale" -n dns "$@"; }
configmap() { render "$@" --show-only templates/configmap.yaml; }
same() { # label file file
  if diff -u "$2" "$3" > "$tmp/diff"; then ok "$1"; else bad "$1"; head -40 "$tmp/diff"; fi
}
# The text of the chart's own settings file (00-chart.toml) in a rendered ConfigMap.
chart_toml() {
  awk '/^  00-chart.toml: \|$/ { on = 1; next } on && /^  [^ ]/ { exit } on { sub(/^    /, ""); print }' <<<"$1"
}
# How many `config_source` lines a rendered ConfigMap holds, in any of its files.
count_lines() { grep -c 'config_source' <<<"$1" || true; }

# 1. Unset, and set to the empty string: the render is the one the chart always made.
render > "$tmp/default.yaml"
render --set configSource= > "$tmp/empty.yaml"
same "allInOne: the default and an empty configSource are the same, byte for byte" "$tmp/default.yaml" "$tmp/empty.yaml"
render "${scaled[@]}" > "$tmp/scaled.yaml"
render "${scaled[@]}" --set configSource= > "$tmp/scaled-empty.yaml"
same "scaled: the default and an empty configSource are the same, byte for byte" "$tmp/scaled.yaml" "$tmp/scaled-empty.yaml"
[ "$(count_lines "$(cat "$tmp/default.yaml" "$tmp/scaled.yaml")")" = 0 ] && ok "the default renders no config_source" || bad "the default renders a config_source"

# 2. file and gitops: one line in the settings file, in a [cluster] table, and nothing else changes.
for v in file gitops; do
  for mode in allInOne scaled; do
    args=(--set "mode=$mode" --set cluster.bootstrapSecret.existingSecret=join)
    render "${args[@]}" > "$tmp/base-$mode.yaml"
    render "${args[@]}" --set "configSource=$v" > "$tmp/$v-$mode.yaml"
    cm=$(configmap "${args[@]}" --set "configSource=$v")
    toml=$(chart_toml "$cm")
    [ "$(count_lines "$cm")" = 1 ] && ok "$mode, $v: one config_source line in the ConfigMap" || bad "$mode, $v: $(count_lines "$cm") config_source lines"
    if grep -qx "config_source = \"$v\"" <<<"$toml" && [ "$(grep -c '^\[cluster\]$' <<<"$toml")" = 1 ]; then
      ok "$mode, $v: [cluster] config_source = \"$v\" in 00-chart.toml"
    else
      bad "$mode, $v: 00-chart.toml says: $(grep -n -A1 '^\[cluster\]' <<<"$toml")"
    fi
    # The only difference from the default render is the three added lines of the ConfigMap, and the
    # checksum of it on the pods (which makes them restart when the file changes).
    diff "$tmp/base-$mode.yaml" "$tmp/$v-$mode.yaml" | grep '^[<>]' > "$tmp/all-lines" || true
    grep -v 'checksum/config:' "$tmp/all-lines" > "$tmp/lines" || true
    if [ "$(grep -c '^<' "$tmp/lines")" = 0 ] && [ "$(grep -c '^>' "$tmp/lines")" = 3 ] \
      && [ "$(grep -c 'checksum/config:' "$tmp/all-lines")" -ge 2 ]; then
      ok "$mode, $v: three lines added to the ConfigMap and its checksum on the pods changes, nothing else"
    else
      bad "$mode, $v: the render changed more than the ConfigMap"; head -20 "$tmp/all-lines"
    fi
    # The file still reads as TOML (when the machine has Python 3.11's tomllib).
    if python3 -c 'import tomllib' 2>/dev/null; then
      if python3 -c 'import sys, tomllib; t = tomllib.loads(sys.stdin.read()); assert t["cluster"]["config_source"] == sys.argv[1] and t["api"]["listen"]' "$v" <<<"$toml"; then
        ok "$mode, $v: 00-chart.toml parses, and keeps its other tables"
      else
        bad "$mode, $v: 00-chart.toml does not parse as it should"
      fi
    fi
  done
done

# 3. The setting reaches every pod through the one ConfigMap they all mount; nothing else holds it.
for f in statefulset resolvers; do
  if render "${scaled[@]}" --set configSource=gitops --show-only "templates/$f.yaml" | grep -q config_source; then
    bad "templates/$f.yaml mentions config_source"
  else
    ok "templates/$f.yaml has none: the pods read the ConfigMap"
  fi
done

# 4. Anything else is refused by the schema, naming the value.
for v in git gitOps true Gitops " "; do
  if out=$(render --set "configSource=$v" 2>&1); then
    bad "configSource=\"$v\" rendered"
  elif grep -q 'configSource' <<<"$out"; then
    ok "configSource=\"$v\" is refused, naming the key"
  else
    bad "configSource=\"$v\" was refused without naming the key: $out"
  fi
done
if out=$(render --set-json 'configSource=3' 2>&1); then bad "a number rendered"; else ok "a number is refused"; fi

exit "$fail"
